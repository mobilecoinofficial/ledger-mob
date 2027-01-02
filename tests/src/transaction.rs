// Copyright (c) 2022-2023 The MobileCoin Foundation

use std::{sync::Arc, time::Duration};

use mc_core::slip10::Mnemonic;

use ledger_lib::Device;
use std::future::Future;
use tokio::sync::Mutex;
use tracing::{debug, error, info, trace};

use mc_account_keys::AccountKey;
use mc_core::{
    account::{Account, PublicSubaddress},
    consts::{CHANGE_SUBADDRESS_INDEX, DEFAULT_SUBADDRESS_INDEX},
    slip10::Slip10KeyGenerator,
    subaddress::Subaddress,
};
use mc_crypto_ring_signature::onetime_keys::create_shared_secret;
use mc_transaction_builder::{
    DefaultTxOutputsOrdering, RTHMemoBuilder, ReservedSubaddresses, TxBlueprint, TxBlueprintOutput,
};
use mc_transaction_core::{tx::Tx, validation::validate_signature, Amount};
use mc_transaction_extra::{
    AuthenticatedMemoHmacSigner, AuthenticatedSenderMemo, MemoType, SenderMemoCredential,
};
use mc_transaction_signer::types::{TxSignReq, TxSignResp, TxSignSecrets};
use mc_transaction_summary::verify_tx_summary;

use mc_transaction_extra::UnsignedTx;

use ledger_mob::{
    tx::{TransactionHandle, TxConfig},
    DeviceHandle, Error,
};
use ledger_mob_apdu::state::TxState;

use crate::util::{state, wait_state, Shared};

pub struct TransactionExpectation<'a> {
    pub mnemonic: &'a str,
    pub request: &'a str,
}

impl<'a> TransactionExpectation<'a> {
    pub fn mnemonic(&self) -> Mnemonic {
        Mnemonic::from_phrase(self.mnemonic).unwrap()
    }

    pub fn account(&self) -> Account {
        let s = self.mnemonic().derive_slip10_key(0);
        Account::from(&s)
    }

    pub fn tx_req(&self) -> TxSignReq {
        serde_json::from_str(self.request).unwrap()
    }
}

pub const TRANSACTIONS: &[TransactionExpectation<'static>] = &[
    TransactionExpectation {
        mnemonic: "duck deal pretty pen thunder economy wide common goose fit engine main aisle curtain choose cube claim snake enroll detect brief history float unit",
        request: include_str!("../vectors/tx1.json"),
    }, TransactionExpectation {
        mnemonic:"cinnamon gas finger morning fault bean autumn whip envelope foam endless also forest avoid cigar paper mirror royal crime wolf birth vacant foster color",
        request: include_str!("../vectors/tx2.json"),
    }, TransactionExpectation {
        mnemonic: "duck deal pretty pen thunder economy wide common goose fit engine main aisle curtain choose cube claim snake enroll detect brief history float unit",
        request: include_str!("../vectors/tx3.json"),
    }, TransactionExpectation {
        mnemonic: "duck deal pretty pen thunder economy wide common goose fit engine main aisle curtain choose cube claim snake enroll detect brief history float unit",
        request: include_str!("../vectors/tx4.json"),
    }, TransactionExpectation {
        // Change only, consolidates three inputs to our change address
        mnemonic: "duck deal pretty pen thunder economy wide common goose fit engine main aisle curtain choose cube claim snake enroll detect brief history float unit",
        request: include_str!("../vectors/tx5.json"),
    },
];

pub async fn test<'a, T, F>(
    t: T,
    approve: impl Fn() -> F,
    tx: &TransactionExpectation<'a>,
) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    // Setup device handle
    let d = Arc::new(Mutex::new(DeviceHandle::from(t)));

    // Sign and validate the unsigned transaction
    sign(d, approve, &tx.account(), tx.tx_req()).await?;

    Ok(())
}

/// Test transaction signing with hardware signed authenticated sender memos.
///
/// This rebuilds the outputs of the provided transaction using an
/// [RTHMemoBuilder] with a [ledger_mob::tx::DeviceMemoSigner], checks the resulting memos,
/// then signs and validates the transaction as for [test].
pub async fn test_with_memos<'a, T, F, G>(
    t: T,
    unlock: impl Fn() -> G,
    approve: impl Fn() -> F,
    tx: &TransactionExpectation<'a>,
) -> anyhow::Result<()>
where
    T: Device + Send + 'static,
    F: Future<Output = ()>,
    G: Future<Output = ()>,
{
    let req = tx.tx_req();

    // Load account keys
    let account_key = AccountKey::from(tx.mnemonic().derive_slip10_key(0));
    let sender_address = account_key.default_subaddress();
    let change_address = account_key.change_subaddress();

    let unblinding = match &req.secrets {
        TxSignSecrets::TxOutUnblindingData(u) => u,
        _ => anyhow::bail!("transaction memos require unblinding data"),
    };

    // Rebuild transaction blueprint from the unsigned transaction
    let mut outputs = vec![];
    for (tx_out, u) in req.tx_prefix.outputs.iter().zip(unblinding.iter()) {
        let (Some(address), Some(tx_private_key)) = (u.address.clone(), u.tx_private_key) else {
            anyhow::bail!("missing output address or tx private key");
        };
        let amount = Amount::new(u.unmasked_amount.value, u.unmasked_amount.token_id.into());

        outputs.push(if address == change_address {
            TxBlueprintOutput::Change {
                change_destination: ReservedSubaddresses::from(&account_key),
                amount,
                e_fog_hint: tx_out.e_fog_hint.clone(),
                tx_private_key,
            }
        } else {
            TxBlueprintOutput::Recipient {
                recipient: address,
                amount,
                e_fog_hint: tx_out.e_fog_hint.clone(),
                tx_private_key,
            }
        });
    }

    let blueprint = TxBlueprint {
        inputs: req.tx_prefix.inputs.clone(),
        rings: req.rings.clone(),
        outputs,
        fee: Amount::new(req.tx_prefix.fee, req.tx_prefix.fee_token_id.into()),
        tombstone_block: req.tx_prefix.tombstone_block,
        block_version: req.block_version,
    };

    // Setup device handle
    let mut d = DeviceHandle::from(t);

    // Start a device transaction for memo signing, checking the sender
    // address against the device
    info!("Starting memo signing");
    let signer =
        crate::memo::memo_signer(&mut d, unlock, DEFAULT_SUBADDRESS_INDEX, &sender_address).await?;
    let d = Arc::new(Mutex::new(d));

    // Setup memo builder using the device for authenticated sender memos
    let mut memo_builder = RTHMemoBuilder::default();
    let signer: Arc<Box<dyn AuthenticatedMemoHmacSigner + Send + Sync>> =
        Arc::new(Box::new(signer));
    memo_builder.set_authenticated_sender_hmac_signer(signer);
    memo_builder.enable_destination_memo();

    // Build unsigned transaction (signs memos, consumes memo builder
    // and with it the memo signing transaction handle)
    let unsigned = blueprint
        .to_unsigned_tx::<DefaultTxOutputsOrdering>(memo_builder)
        .map_err(|e| anyhow::anyhow!("failed to build unsigned tx: {e:?}"))?;

    // Check memos against those generated using the account private keys
    let cred = SenderMemoCredential::from(&account_key);
    let mut sender_memos = 0;
    for (tx_out, u) in unsigned
        .tx_prefix
        .outputs
        .iter()
        .zip(unsigned.tx_out_unblinding_data.iter())
    {
        let address = u.address.as_ref().unwrap();
        let shared_secret = create_shared_secret(
            address.view_public_key(),
            u.tx_private_key.as_ref().unwrap(),
        );
        let memo = MemoType::try_from(&tx_out.decrypt_memo(&shared_secret))
            .map_err(|e| anyhow::anyhow!("failed to decode memo: {e:?}"))?;

        match memo {
            MemoType::AuthenticatedSender(m) => {
                assert_ne!(address, &change_address, "sender memo on change output");

                let expected = AuthenticatedSenderMemo::new(
                    &cred,
                    address.view_public_key(),
                    &tx_out.public_key,
                )
                .unwrap();
                assert_eq!(m, expected, "device signed memo mismatch");

                sender_memos += 1;
            }
            MemoType::Destination(_) => {
                assert_eq!(address, &change_address, "destination memo on payee output");
            }
            m => anyhow::bail!("unexpected memo type: {m:?}"),
        }
    }
    assert!(sender_memos > 0, "no authenticated sender memos generated");

    // Sign and validate the transaction including signed memos
    let req = TxSignReq {
        account_id: req.account_id,
        tx_prefix: unsigned.tx_prefix,
        rings: unsigned.rings,
        secrets: TxSignSecrets::TxOutUnblindingData(unsigned.tx_out_unblinding_data),
        block_version: unsigned.block_version,
    };

    sign(d, approve, &tx.account(), req).await?;

    Ok(())
}

/// Sign and validate the provided transaction request
async fn sign<T, F>(
    d: Arc<Mutex<DeviceHandle<T>>>,
    approve: impl Fn() -> F,
    account: &Account,
    req: TxSignReq,
) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let change = account.subaddress(CHANGE_SUBADDRESS_INDEX);

    trace!("Request: {:?}", req);

    info!("Starting transaction");

    // Initialise transaction
    let mut signer = TransactionHandle::new(
        TxConfig {
            account_index: 0,
            num_memos: 0,
            num_rings: req.rings.len(),
            request_timeout: Duration::from_millis(500),
            user_timeout: Duration::from_secs(3),
        },
        d,
    )
    .await?;

    // Build the digest for ring signing
    debug!("Fetching signing data");
    let (signing_data, summary, unblinding, digest) =
        req.get_signing_data(&mut rand::rng()).unwrap();

    // Set the message or compute summary depending on block version
    // TODO: is block version the right switch for this..?

    error!(
        "Using extended digest: {:02x?}",
        signing_data.mlsag_signing_digest
    );

    match unblinding {
        None => {
            debug!("Setting tx message");
            signer.set_message(&digest.0).await?;
        }
        Some(unblinding) => {
            debug!("Loading tx summary");
            signer
                .set_tx_summary(req.block_version, &digest.0, &summary, &unblinding)
                .await?;

            // TODO: check signing_data matches computed mlsag_signing_digest
            let mut m = [0u8; 32];
            m.copy_from_slice(&digest.0[..]);

            let (expected_digest, _report) = verify_tx_summary(
                &m,
                &summary,
                &unblinding,
                account.view_private_key().clone().inner(),
                PublicSubaddress::from(&change),
            )
            .unwrap();

            assert_eq!(
                &expected_digest[..],
                &signing_data.mlsag_signing_digest[..],
                "summary generated digest mismatch"
            );
        }
    }

    // Trigger approver function
    approve().await;

    // Await user input
    debug!("Waiting for user confirmation");
    signer.await_approval(20).await?;

    // Execute signing (signs rings etc.)
    debug!("Executing signing operation");
    let signature = signing_data
        .sign(&req.rings, &signer, &mut rand::rng())
        .map_err(|e| anyhow::anyhow!("Ring signing error: {:?}", e))?;

    debug!("Signing complete");

    // Build sign response
    let resp = TxSignResp {
        account_id: req.account_id,
        tx: Tx {
            prefix: req.tx_prefix.clone(),
            signature,
            fee_map_digest: vec![],
        },
        // TODO: fill / check these
        txos: vec![],
    };

    trace!("Response: {:?}", resp);

    // Signal transaction is complete
    signer.complete().await?;

    info!("Transaction complete! validating signature");

    // Validate generated transaction signature
    validate_signature(req.block_version, &resp.tx, &mut rand::rng()).unwrap();

    Ok(())
}

/// Check a new transaction cannot be started while a transaction approval
/// is pending, and that the attempt does not dismiss the approval prompt.
pub async fn refuses_pending_approval<T, F>(t: T, approve: impl Fn() -> F) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let d = DeviceHandle::from(t);

    // Start a (blind) transaction and move to the pending approval state
    let mut pending = d.transaction_handle(0, 0, 1, 3).await?;
    pending.set_message(&[0xaa; 32]).await?;
    assert_eq!(state(&mut pending).await?, TxState::Pending);

    // Attempting to start another transaction must fail...
    let r = d.transaction_handle(0, 0, 1, 3).await;
    assert!(
        matches!(r, Err(Error::ApprovalPending)),
        "expected approval pending, got: {:?}",
        r.map(|_| ())
    );

    // ...without cancelling the pending transaction
    assert_eq!(
        state(&mut pending).await?,
        TxState::Pending,
        "pending approval dismissed by new transaction"
    );

    // The original transaction can still be approved
    approve().await;
    pending.await_approval(10).await?;

    pending.complete().await?;

    Ok(())
}

/// Check a blind message with an invalid length is rejected, and that the
/// same transaction can be retried with a valid message (MOB-2026-L7).
///
/// Blind signing must be enabled prior to calling this.
pub async fn blind_message_length_retry<T, A>(t: T, approve: impl Fn() -> A) -> anyhow::Result<()>
where
    T: Device + Send,
    A: Future<Output = ()>,
{
    let d = DeviceHandle::from(t);
    let mut tx = d.transaction_handle(0, 0, 1, 3).await?;

    // Rejected by the device, without changing the transaction state
    for n in [31, 33] {
        let r = tx.set_message(&[0xaa; 64][..n]).await;
        assert!(
            matches!(r, Err(ref e) if !matches!(e, Error::DigestMismatch)),
            "expected length {n} to be rejected by the device, got: {r:?}"
        );
        assert_eq!(state(&mut tx).await?, TxState::SignMemos);
    }

    // A valid message is then accepted by the same handle
    tx.set_message(&[0xaa; 32]).await?;
    assert_eq!(state(&mut tx).await?, TxState::Pending);

    approve().await;
    tx.await_approval(10).await?;

    tx.complete().await?;

    Ok(())
}

/// Check blind signing is rejected by default, and that the same transaction
/// can be retried once this has been enabled (MOB-2026-M2)
pub async fn blind_signing_retry<T, E, A>(
    t: T,
    enable: impl Fn() -> E,
    approve: impl Fn() -> A,
) -> anyhow::Result<()>
where
    T: Device + Send,
    E: Future<Output = ()>,
    A: Future<Output = ()>,
{
    let d = DeviceHandle::from(t);
    let mut tx = d.transaction_handle(0, 0, 1, 3).await?;

    // Rejected by default, without changing the transaction state
    let r = tx.set_message(&[0xaa; 32]).await;
    assert!(
        matches!(r, Err(Error::BlindSigningDisabled)),
        "expected blind signing disabled, got: {r:?}"
    );
    assert_eq!(state(&mut tx).await?, TxState::SignMemos);

    // Accepted by the same handle once enabled
    enable().await;
    tx.set_message(&[0xaa; 32]).await?;
    assert_eq!(state(&mut tx).await?, TxState::Pending);

    approve().await;
    tx.await_approval(10).await?;

    tx.complete().await?;

    Ok(())
}

/// Check a transaction can be retried following an approval timeout,
/// without requiring the user to dismiss the stale approval prompt.
pub async fn retry_after_timeout<'a, T, F>(
    t: T,
    approve: impl Fn() -> F,
    tx: &TransactionExpectation<'a>,
) -> anyhow::Result<()>
where
    T: Device + Send,
    F: Future<Output = ()>,
{
    let req = tx.tx_req();

    let unsigned = UnsignedTx {
        tx_prefix: req.tx_prefix,
        rings: req.rings,
        tx_out_unblinding_data: match req.secrets {
            TxSignSecrets::TxOutUnblindingData(u) => u,
            _ => anyhow::bail!("transaction summary requires unblinding data"),
        },
        block_version: req.block_version,
    };

    // Setup device handle, with a second handle for observing device state
    let t = Shared::new(t);
    let mut watch = t.clone();
    let mut d = DeviceHandle::from(t);

    // Attempt transaction without approval, this must time out
    info!("Starting transaction (no approval)");
    let r = d.transaction(0, 1, unsigned.clone()).await;
    assert!(
        matches!(r, Err(Error::UserTimeout)),
        "expected user timeout, got: {:?}",
        r.map(|_| ())
    );

    // The timed out transaction must have been cancelled
    assert_ne!(
        state(&mut watch).await?,
        TxState::Pending,
        "approval prompt left pending following timeout"
    );

    // Retry the transaction, approving once the prompt is displayed
    info!("Retrying transaction");
    let (r, _) = tokio::join!(d.transaction(0, 20, unsigned.clone()), async {
        if wait_state(&mut watch, TxState::Pending, Duration::from_secs(20)).await {
            watch.exclusive(approve()).await;
        }
    });
    let (signed, _txos) = r?;

    // Validate generated transaction signature
    validate_signature(unsigned.block_version, &signed, &mut rand::rng()).unwrap();

    Ok(())
}

/// Token id with no name and the longest numeric label,
/// `(18446744073709551615)`. With [UNDISPLAYABLE_FEE] this is more than the
/// two lines of a value on the approval screens can hold.
pub const UNDISPLAYABLE_TOKEN_ID: u64 = u64::MAX;

/// Longest fee, see [UNDISPLAYABLE_TOKEN_ID]
pub const UNDISPLAYABLE_FEE: u64 = u64::MAX;

/// Status word for `ledger_mob_core::engine::Error::NotDisplayable`
pub const NOT_DISPLAYABLE_STATUS: (u8, u8) = (0x6d, 0x13);

/// Load the summary for the provided transaction with a fee the device can
/// not show in full, checking this is refused when the summary is completed
/// rather than offered for approval (MOB-2026-M6).
///
/// This is refused by the device UI (which knows what fits the display)
/// rather than the engine, so only applies to tests against the firmware.
pub async fn test_not_displayable<'a, T>(
    t: T,
    tx: &TransactionExpectation<'a>,
) -> anyhow::Result<()>
where
    T: Device + Send,
{
    let req = tx.tx_req();

    // Initialise transaction
    let mut signer = TransactionHandle::new(
        TxConfig {
            account_index: 0,
            num_memos: 0,
            num_rings: req.rings.len(),
            request_timeout: Duration::from_millis(500),
            user_timeout: Duration::from_secs(3),
        },
        Arc::new(Mutex::new(DeviceHandle::from(t))),
    )
    .await?;

    let (_signing_data, mut summary, unblinding, digest) =
        req.get_signing_data(&mut rand::rng()).unwrap();
    let unblinding = unblinding.expect("transaction has no summary");

    // Swap the fee for one the approver has no room for
    summary.fee = UNDISPLAYABLE_FEE;
    summary.fee_token_id = UNDISPLAYABLE_TOKEN_ID;

    let r = signer
        .set_tx_summary(req.block_version, &digest.0, &summary, &unblinding)
        .await;

    match r {
        Err(ledger_mob::Error::Transport(ledger_lib::Error::UnknownStatus(a, b)))
            if (a, b) == NOT_DISPLAYABLE_STATUS =>
        {
            Ok(())
        }
        r => Err(anyhow::anyhow!(
            "expected not-displayable refusal, received: {r:?}"
        )),
    }
}

/// Load the summary for a transaction that only pays our change address (as
/// when consolidating inputs), checking this is accepted and left pending
/// approval (MOB-2026-L1.3).
///
/// Change is not listed as an output in the summary report, so the report
/// for this has a fee and a total but no outputs, callers check how this is
/// presented for approval.
pub async fn test_change_only<'a, T>(t: T, tx: &TransactionExpectation<'a>) -> anyhow::Result<()>
where
    T: Device + Send,
{
    let req = tx.tx_req();
    let account = tx.account();

    // Initialise transaction
    let mut signer = TransactionHandle::new(
        TxConfig {
            account_index: 0,
            num_memos: 0,
            num_rings: req.rings.len(),
            request_timeout: Duration::from_millis(500),
            user_timeout: Duration::from_secs(3),
        },
        Arc::new(Mutex::new(DeviceHandle::from(t))),
    )
    .await?;

    let (_signing_data, summary, unblinding, digest) =
        req.get_signing_data(&mut rand::rng()).unwrap();
    let unblinding = unblinding.expect("transaction has no summary");

    // Check the host side verifier agrees there is nothing but the fee to
    // report, so the device is being offered a change only transaction
    let mut m = [0u8; 32];
    m.copy_from_slice(&digest.0[..]);
    let (_digest, report) = verify_tx_summary(
        &m,
        &summary,
        &unblinding,
        account.view_private_key().clone().inner(),
        PublicSubaddress::from(&account.subaddress(CHANGE_SUBADDRESS_INDEX)),
    )
    .map_err(|e| anyhow::anyhow!("change only summary rejected by verifier: {e:?}"))?;
    anyhow::ensure!(
        report.outputs.is_empty(),
        "expected no outputs in change only report: {:?}",
        report.outputs
    );

    signer
        .set_tx_summary(req.block_version, &digest.0, &summary, &unblinding)
        .await
        .map_err(|e| anyhow::anyhow!("change only summary refused: {e:?}"))?;

    Ok(())
}
