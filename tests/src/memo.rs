// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Memo signing tests

use std::{future::Future, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use mc_crypto_memo_mac::compute_category1_hmac;
use rand_core::Rng;
use tracing::{debug, info};

use mc_account_keys::{AccountKey, PublicAddress, ShortAddressHash};
use mc_core::{
    account::{Account, RingCtAddress},
    consts::DEFAULT_SUBADDRESS_INDEX,
    keys::{SubaddressViewPublic, TxOutPublic},
    slip10::{Mnemonic, Slip10KeyGenerator},
    subaddress::Subaddress,
};
use mc_crypto_keys::{CompressedRistrettoPublic, KexReusablePrivate, RistrettoPrivate};
use mc_crypto_ring_signature::onetime_keys::create_tx_out_public_key;
use mc_transaction_extra::{
    AuthenticatedMemoHmacSigner, AuthenticatedSenderMemo,
    AuthenticatedSenderWithPaymentIntentIdMemo, AuthenticatedSenderWithPaymentRequestIdMemo,
    RegisteredMemoType,
};
use mc_util_from_random::FromRandom;

use ledger_lib::Device;

use ledger_mob::{
    tx::{DeviceMemoSigner, TransactionHandle},
    DeviceHandle, Error,
};
use ledger_mob_apdu::{state::TxState, tx::*};

/// Test memo HMAC signing and verification
pub async fn hmac<T, F>(
    t: T,
    approve: impl Fn() -> F,
    mnemonic: Mnemonic,
    _ring_size: usize,
) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let mut buff = [0u8; 256];

    debug!("using mnemonic: '{}'", mnemonic.phrase());

    // Derive base key from seed
    let slip10key = mnemonic.derive_slip10_key(0);
    info!("slip10: {}", STANDARD.encode(&slip10key));
    let account = Account::from(&slip10key);
    let sender_subaddr = account.subaddress(DEFAULT_SUBADDRESS_INDEX);

    info!("MEMO sign test start");

    let mut t = DeviceHandle::<T>::from(t);

    // Memo signing requires the app to be unlocked by wallet sync approval
    // (MOB-2026-M3), as clients do prior to building a transaction
    if t.account_keys(0).await.is_err() {
        // Set approved
        approve().await;

        // Retry request (for some reason the simulator fails the first
        // time this is re-requested, though the device does not..?)
        let _ = t.account_keys(0).await;

        t.account_keys(0).await?;
    }

    // Setup fake transaction and target
    let onetime_private_key = RistrettoPrivate::from_random(&mut rand::rng());

    let target = Account::new(
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
    );
    let target_subaddr = target.subaddress(10);

    // Derive txout_public_key from onetime_private_key and target subaddress
    let tx_out_public_key = create_tx_out_public_key(
        &onetime_private_key,
        target_subaddr.spend_public_key().as_ref(),
    );

    // Ensure the device is in the Init state before proceeding
    t.reset(Duration::from_secs(1)).await?;

    // Initialise transaction
    debug!("Initialise transaction");
    let tx_init = TxInit::new(0, 1);
    let r = t
        .request::<TxInfo>(tx_init, &mut buff, Duration::from_secs(1))
        .await
        .unwrap();

    debug!("State: {:?}", r);

    // Sign memo
    let mut payload = [0u8; 48];
    rand::rng().fill_bytes(&mut payload);

    let tx_memo_sign = TxMemoSign::new(
        DEFAULT_SUBADDRESS_INDEX,
        tx_out_public_key.into(),
        target_subaddr.view_public_key(),
        AuthenticatedSenderMemo::MEMO_TYPE_BYTES,
        payload,
    );

    debug!("Request memo sign");
    let r = t
        .request::<TxMemoSig>(tx_memo_sign, &mut buff, Duration::from_secs(1))
        .await
        .unwrap();

    // Device must remain in the memo signing state, reporting the
    // index of the memo that was signed
    assert_eq!(r.state, TxState::SignMemos);
    assert_eq!(r.value, 0);

    // Reverse KX using receiver subaddress spend private and sender subaddress view public
    let target_view_private: &RistrettoPrivate = target_subaddr.view_private_key().as_ref();
    let sender_spend_public = sender_subaddr.spend_public_key();
    let shared_secret = target_view_private.key_exchange(sender_spend_public.as_ref());

    // Re-compute HMAC
    let hmac_value = compute_category1_hmac(
        shared_secret.as_ref(),
        &CompressedRistrettoPublic::from(&tx_out_public_key),
        AuthenticatedSenderMemo::MEMO_TYPE_BYTES,
        &payload,
    );

    // Check values match
    assert_eq!(hmac_value, r.hmac);

    Ok(())
}

/// Create a [DeviceMemoSigner] for the provided sender address, handling
/// the approval UX required to fetch subaddress keys from a locked device.
pub async fn memo_signer<T, F>(
    d: &mut DeviceHandle<T>,
    approve: impl Fn() -> F,
    sender_subaddress_index: u64,
    sender_address: &PublicAddress,
) -> Result<DeviceMemoSigner<T>, Error>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    match d
        .memo_signer(0, sender_subaddress_index, sender_address, 3)
        .await
    {
        // App requires approval
        Err(e) if !matches!(e, Error::AddressMismatch) => {
            // Set approved
            approve().await;

            // Retry request (see subaddress tests, the simulator fails
            // the first re-request following approval)
            let _ = d
                .memo_signer(0, sender_subaddress_index, sender_address, 3)
                .await;

            d.memo_signer(0, sender_subaddress_index, sender_address, 3)
                .await
        }
        r => r,
    }
}

/// Test authenticated sender memo construction via [DeviceMemoSigner],
/// validating each of the supported memo types from the receiver side.
pub async fn authenticated_sender<T, F>(
    t: T,
    approve: impl Fn() -> F,
    mnemonic: Mnemonic,
) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let mut rng = rand::rng();

    // Derive sender account from mnemonic
    let sender = AccountKey::from(mnemonic.derive_slip10_key(0));
    let sender_address = sender.subaddress(DEFAULT_SUBADDRESS_INDEX);

    // Setup random receiver and tx out keys
    let receiver = AccountKey::new(
        &RistrettoPrivate::from_random(&mut rng),
        &RistrettoPrivate::from_random(&mut rng),
    );
    let receiver_address = receiver.subaddress(10);
    let receiver_view_private = receiver.subaddress_view_private(10);

    let tx_private_key = RistrettoPrivate::from_random(&mut rng);
    let tx_out_public_key = CompressedRistrettoPublic::from(&create_tx_out_public_key(
        &tx_private_key,
        receiver_address.spend_public_key(),
    ));

    let mut d = DeviceHandle::from(t);

    // Start a device transaction for memo signing
    let signer = memo_signer(&mut d, &approve, DEFAULT_SUBADDRESS_INDEX, &sender_address).await?;

    assert_eq!(
        signer.sender_address_hash(),
        ShortAddressHash::from(&sender_address)
    );

    // Memo signers must not be created for addresses that do not match
    // the device subaddress (wrong subaddress index, or another account)
    for (index, address) in [
        (DEFAULT_SUBADDRESS_INDEX + 1, &sender_address),
        (DEFAULT_SUBADDRESS_INDEX, &receiver_address),
    ] {
        let r = d.memo_signer(0, index, address, 3).await;
        assert!(
            matches!(r, Err(Error::AddressMismatch)),
            "expected address mismatch, got: {:?}",
            r.map(|_| ())
        );
    }

    // 0x0100 authenticated sender memo
    debug!("Signing authenticated sender memo");
    let memo = AuthenticatedSenderMemo::new(
        &signer,
        receiver_address.view_public_key(),
        &tx_out_public_key,
    )
    .map_err(|e| anyhow::anyhow!("memo signing failed: {e:?}"))?;

    assert_eq!(
        memo.sender_address_hash(),
        ShortAddressHash::from(&sender_address)
    );
    assert!(
        bool::from(memo.validate(&sender_address, &receiver_view_private, &tx_out_public_key)),
        "authenticated sender memo validation failed"
    );

    // 0x0101 authenticated sender memo with payment request id
    debug!("Signing authenticated sender memo with payment request id");
    let memo = AuthenticatedSenderWithPaymentRequestIdMemo::new(
        &signer,
        receiver_address.view_public_key(),
        &tx_out_public_key,
        1234,
    )
    .map_err(|e| anyhow::anyhow!("memo signing failed: {e:?}"))?;

    assert_eq!(memo.payment_request_id(), 1234);
    assert!(
        bool::from(memo.validate(&sender_address, &receiver_view_private, &tx_out_public_key)),
        "payment request id memo validation failed"
    );

    // 0x0102 authenticated sender memo with payment intent id
    debug!("Signing authenticated sender memo with payment intent id");
    let memo = AuthenticatedSenderWithPaymentIntentIdMemo::new(
        &signer,
        receiver_address.view_public_key(),
        &tx_out_public_key,
        5678,
    )
    .map_err(|e| anyhow::anyhow!("memo signing failed: {e:?}"))?;

    assert_eq!(memo.payment_intent_id(), 5678);
    assert!(
        bool::from(memo.validate(&sender_address, &receiver_view_private, &tx_out_public_key)),
        "payment intent id memo validation failed"
    );

    // A memo signed for one tx out must not validate against another
    let other_tx_out_public_key = CompressedRistrettoPublic::from(&create_tx_out_public_key(
        &RistrettoPrivate::from_random(&mut rng),
        receiver_address.spend_public_key(),
    ));
    assert!(
        !bool::from(memo.validate(
            &sender_address,
            &receiver_view_private,
            &other_tx_out_public_key
        )),
        "memo validated against the wrong tx out"
    );

    Ok(())
}

/// Test memo signing is refused until the user approves wallet sync, and the
/// refused request does not alter the transaction digest (MOB-2026-M3)
///
/// Note: this requires a locked app, and the `approve` function to approve wallet sync
pub async fn requires_approval<T, F>(mut t: T, approve: impl Fn() -> F) -> anyhow::Result<()>
where
    T: Device,
    F: Future<Output = ()>,
{
    let mut buff = [0u8; 256];

    // Setup fake transaction and target
    let onetime_private_key = RistrettoPrivate::from_random(&mut rand::rng());

    let target = Account::new(
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
    );
    let target_subaddr = target.subaddress(10);

    let tx_out_public_key = create_tx_out_public_key(
        &onetime_private_key,
        target_subaddr.spend_public_key().as_ref(),
    );

    // Initialise transaction (does not require approval)
    let init = t
        .request::<TxInfo>(TxInit::new(0, 1), &mut buff, Duration::from_secs(1))
        .await?;

    let tx_memo_sign = TxMemoSign::new(
        DEFAULT_SUBADDRESS_INDEX,
        tx_out_public_key.into(),
        target_subaddr.view_public_key(),
        [0, 1],
        [0xaa; 48],
    );

    // Memo signing is refused while the app is locked
    let r = t
        .request::<TxMemoSig>(tx_memo_sign.clone(), &mut buff, Duration::from_secs(1))
        .await;
    assert!(r.is_err(), "memo signed without approval: {r:?}");

    // Approve wallet sync
    approve().await;

    // Retry until signed (the simulator may fail the first re-request)
    let mut sig = None;
    for _ in 0..10 {
        match t
            .request::<TxMemoSig>(tx_memo_sign.clone(), &mut buff, Duration::from_secs(1))
            .await
        {
            Ok(v) => {
                sig = Some(v);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
    let sig = sig.expect("memo not signed after approval");

    // Check refused requests did not alter the digest, the memo is applied once
    let mut expected = init.digest.clone();
    expected.update(&tx_memo_sign.hash());
    assert_eq!(sig.digest, expected);

    Ok(())
}

/// Test memo signing on a locked device waits for the user to approve wallet
/// sync, and stays in sync with the device afterwards (MOB-2026-M3)
///
/// Note: this requires a locked app, and the `approve` function to approve wallet sync
pub async fn waits_for_approval<T, F>(t: T, approve: impl Fn() -> F) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let mut d = DeviceHandle::from(t);
    let tx = d.transaction_handle(0, 1, 1, 10).await?;

    let target = Account::new(
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
    )
    .subaddress(10);
    let tx_out_public_key = create_tx_out_public_key(
        &RistrettoPrivate::from_random(&mut rand::rng()),
        target.spend_public_key().as_ref(),
    )
    .into();
    let view_public = target.view_public_key();
    let sign = || {
        tx.memo_sign(
            DEFAULT_SUBADDRESS_INDEX,
            &tx_out_public_key,
            &view_public,
            &[0, 1],
            &[0xaa; 48],
        )
    };

    // Approve once the signing request is waiting on the user
    let (first, _) = tokio::join!(sign(), async {
        tokio::time::sleep(Duration::from_millis(500)).await;

        // Other handles must not be blocked while this is pending
        tokio::time::timeout(Duration::from_millis(400), d.app_info())
            .await
            .expect("device blocked while waiting for approval")
            .expect("app info request failed");

        approve().await;
    });
    let first = first?;

    // Sign again without approval, checking the digest is still in sync
    assert_eq!(first, sign().await?);

    Ok(())
}

/// Test a memo deferred pending approval is not signed in another transaction,
/// where its own transaction is reset while waiting on the user (MOB-2026-M3)
///
/// Note: this requires a locked app, and the `approve` function to approve wallet sync
pub async fn approval_wait_detects_reset<T, F>(t: T, approve: impl Fn() -> F) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let d = DeviceHandle::from(t);
    let tx_a = d.transaction_handle(0, 1, 1, 10).await?;

    let target = Account::new(
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
        RistrettoPrivate::from_random(&mut rand::rng()).into(),
    )
    .subaddress(10);
    let tx_out_public_key = create_tx_out_public_key(
        &RistrettoPrivate::from_random(&mut rand::rng()),
        target.spend_public_key().as_ref(),
    )
    .into();
    let view_public = target.view_public_key();

    // While the signing request is waiting on the user, start another
    // transaction (resetting the first) and sign a memo with this, which
    // also waits on the user, then approve
    let (first, second) = tokio::join!(sign_memo(&tx_a, &tx_out_public_key, &view_public), async {
        tokio::time::sleep(Duration::from_millis(500)).await;

        let tx_b = d.transaction_handle(0, 1, 1, 10).await?;

        let (r, _) = tokio::join!(sign_memo(&tx_b, &tx_out_public_key, &view_public), async {
            tokio::time::sleep(Duration::from_millis(500)).await;

            approve().await;
        });

        Ok::<_, Error>((tx_b, r?))
    });
    let (tx_b, second) = second?;

    // The deferred memo must not be re-issued into the new transaction
    assert!(
        matches!(first, Err(Error::DigestMismatch)),
        "unexpected memo signing result: {first:?}"
    );

    // The new transaction is unaffected, so remains in sync with the device
    assert_eq!(
        second,
        sign_memo(&tx_b, &tx_out_public_key, &view_public).await?
    );

    Ok(())
}

/// Sign a fixed memo using the provided transaction
async fn sign_memo<T: Device + Send>(
    tx: &TransactionHandle<T>,
    tx_out_public_key: &TxOutPublic,
    view_public: &SubaddressViewPublic,
) -> Result<[u8; 16], Error> {
    tx.memo_sign(
        DEFAULT_SUBADDRESS_INDEX,
        tx_out_public_key,
        view_public,
        &[0, 1],
        &[0xaa; 48],
    )
    .await
}
