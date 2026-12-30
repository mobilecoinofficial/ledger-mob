// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Memo signing API
//!
//!

use futures::executor::block_on;
use ledger_lib::Device;
use ledger_mob_apdu::{
    state::TxState,
    tx::{TxInfo, TxInfoReq, TxMemoSig, TxMemoSign},
};

use mc_core::{
    account::{PublicSubaddress, RingCtAddress},
    keys::{SubaddressViewPublic, TxOutPublic},
};
use mc_transaction_signer::traits::MemoHmacSigner;

use crate::handle::{is_approval_required, wait_unlocked};

use super::{check_digest, check_state, Error, TransactionHandle};

/// Sync [MemoHmacSigner] implementation for [TransactionHandle]
///
/// Note: this MUST be called from a tokio context
impl<T: Device> MemoHmacSigner for TransactionHandle<T> {
    type Error = Error;

    /// Compute the HMAC signature for the provided memo and target address
    fn compute_memo_hmac_sig(
        &self,
        sender_subaddress_index: u64,
        tx_public_key: &TxOutPublic,
        target_subaddress: PublicSubaddress,
        memo_type: &[u8; 2],
        memo_data_sans_hmac: &[u8; 48],
    ) -> Result<[u8; 16], Self::Error> {
        tokio::task::block_in_place(|| {
            block_on(async {
                self.memo_sign(
                    sender_subaddress_index,
                    tx_public_key,
                    &target_subaddress.view_public_key(),
                    memo_type,
                    memo_data_sans_hmac,
                )
                .await
            })
        })
    }
}

impl<T: Device> TransactionHandle<T> {
    /// Asynchronously compute the HMAC signature for the provided memo
    /// and target subaddress view public key.
    ///
    /// See [MemoHmacSigner] and
    /// [DeviceMemoSigner][super::DeviceMemoSigner] for the public blocking
    /// APIs.
    ///
    /// If the device is locked this waits for the user to approve wallet sync,
    /// and so MUST be called from a tokio context.
    pub async fn memo_sign(
        &self,
        sender_subaddress_index: u64,
        tx_public_key: &TxOutPublic,
        target_view_public: &SubaddressViewPublic,
        memo_type: &[u8; 2],
        memo_data_sans_hmac: &[u8; 48],
    ) -> Result<[u8; 16], Error> {
        let mut buff_a = [0u8; 256];
        let mut buff_b = [0u8; 256];
        let mut buff_c = [0u8; 256];

        // TODO: device state has tx_out_private_key,
        // other memo keys recoverable from target_subaddress,
        // though this doesn't match proposed API?

        // TODO: check transaction / engine state is correct for memo signing

        // Build memo signing request
        let tx_memo_sign = TxMemoSign::new(
            sender_subaddress_index,
            tx_public_key.clone(),
            target_view_public.clone(),
            *memo_type,
            *memo_data_sans_hmac,
        );

        // Compute updated transaction digest, this is only committed once the
        // device has accepted the request as the device does not update it for
        // requests deferred pending user approval.
        let mut digest = self.state.borrow().digest.clone();
        digest.update(&tx_memo_sign.hash());

        // Execute memo signing, the device requires the user to approve
        // wallet sync prior to signing memos (MOB-2026-M3)
        // NOTE: only deferred requests are re-issued, following any other error
        // (eg. a timeout) the device may have already signed this memo.
        let request_timeout = self.info.request_timeout;
        let r = self
            .t
            .lock()
            .await
            .request::<TxMemoSig>(tx_memo_sign.clone(), &mut buff_a, request_timeout)
            .await
            .map_err(Error::from);
        let r = match r {
            Ok(v) => v,
            Err(e) if is_approval_required(&e) => {
                wait_unlocked(&self.t, request_timeout, self.info.user_timeout).await?;

                // The device is not locked while waiting on the user, so
                // another handle may have reset this transaction and started
                // its own. Check this is still the open transaction, holding
                // the device until the request is re-issued, so the memo is
                // never signed as part of another transaction.
                let mut t = self.t.lock().await;

                let info = t
                    .request::<TxInfo>(TxInfoReq {}, &mut buff_c, request_timeout)
                    .await?;
                check_state(info.state, TxState::SignMemos)?;
                check_digest(&info.digest, &self.state.borrow().digest)?;

                t.request::<TxMemoSig>(tx_memo_sign, &mut buff_b, request_timeout)
                    .await?
            }
            Err(e) => return Err(e),
        };

        // Check state and expected digest
        check_state(r.state, TxState::SignMemos)?;
        check_digest(&r.digest, &digest)?;

        // Update transaction digest and submitted memo count
        {
            let mut state = self.state.borrow_mut();
            state.digest = digest;
            state.memo_count += 1;
        }

        Ok(r.hmac)
    }
}
