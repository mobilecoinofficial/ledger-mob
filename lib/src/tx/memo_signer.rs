// Copyright (c) 2022-2026 The MobileCoin Foundation

//! [AuthenticatedMemoHmacSigner] adapter for hardware wallets
//!
//! This allows a device to be plugged into the `mc-transaction-builder`
//! memo builders (eg. `RTHMemoBuilder::set_authenticated_sender_hmac_signer`)
//! so authenticated sender memos can be signed without the subaddress
//! spend private key leaving the device.

use core::fmt;
use std::sync::Mutex;

use futures::executor::block_on;
use ledger_lib::Device;

use mc_account_keys::ShortAddressHash;
use mc_core::keys::{SubaddressViewPublic, TxOutPublic};
use mc_crypto_keys::{CompressedRistrettoPublic, RistrettoPublic};
use mc_transaction_core::NewMemoError;
use mc_transaction_extra::AuthenticatedMemoHmacSigner;

use super::TransactionHandle;

/// Hardware wallet backed [AuthenticatedMemoHmacSigner].
///
/// This wraps a [TransactionHandle] in the memo signing state (ie. freshly
/// created via
/// [DeviceHandle::transaction_handle][crate::DeviceHandle::transaction_handle]),
/// and requests one memo HMAC from the device per authenticated sender memo.
///
/// Memos must be signed _before_ the unsigned transaction exists (the
/// encrypted memo is part of each `TxOut`), so the memo signing session is
/// separate from the ring signing session: once the memo builder has been
/// consumed, sign the resulting `UnsignedTx` with
/// [DeviceHandle::transaction][crate::DeviceHandle::transaction], which
/// starts a new device transaction.
///
/// The memo signing session is not closed when the signer is dropped (the
/// memo builders take ownership of the signer, and the protocol has no way
/// to tie a late close to this session), instead any incomplete session is
/// reset when the next transaction or identity request is started.
///
/// Note: memo signing is blocking and MUST be called from a multi-threaded
/// tokio context.
pub struct DeviceMemoSigner<T: Device> {
    /// Transaction handle used for memo signing
    handle: Mutex<TransactionHandle<T>>,

    /// Subaddress index of the sender subaddress we are identifying as
    sender_subaddress_index: u64,

    /// Short address hash of the sender address we are identifying as
    sender_address_hash: ShortAddressHash,
}

impl<T: Device> DeviceMemoSigner<T> {
    /// Create a new memo signer using the provided transaction handle.
    ///
    /// `sender_address_hash` MUST be the hash of the public address for
    /// `sender_subaddress_index` on the account the [TransactionHandle] was
    /// created for, otherwise recipients will fail to validate the memo.
    /// This is computed by the caller as the hash covers fog information
    /// that is not known to the device.
    pub fn new(
        handle: TransactionHandle<T>,
        sender_subaddress_index: u64,
        sender_address_hash: ShortAddressHash,
    ) -> Self {
        Self {
            handle: Mutex::new(handle),
            sender_subaddress_index,
            sender_address_hash,
        }
    }

    /// Fetch the subaddress index used for memo signing
    pub fn sender_subaddress_index(&self) -> u64 {
        self.sender_subaddress_index
    }

    /// Consume the signer, returning the underlying [TransactionHandle]
    pub fn into_inner(self) -> TransactionHandle<T> {
        self.handle.into_inner().unwrap_or_else(|e| e.into_inner())
    }
}

impl<T: Device> fmt::Debug for DeviceMemoSigner<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceMemoSigner")
            .field("sender_subaddress_index", &self.sender_subaddress_index)
            .field("sender_address_hash", &self.sender_address_hash)
            .finish_non_exhaustive()
    }
}

impl<T: Device> AuthenticatedMemoHmacSigner for DeviceMemoSigner<T> {
    fn sender_address_hash(&self) -> ShortAddressHash {
        self.sender_address_hash
    }

    fn compute_category1_hmac(
        &self,
        receiving_subaddress_view_public_key: &RistrettoPublic,
        tx_out_public_key: &CompressedRistrettoPublic,
        memo_type_bytes: [u8; 2],
        memo_data_sans_hmac: &[u8; 48],
    ) -> Result<[u8; 16], NewMemoError> {
        let tx_out_public_key = RistrettoPublic::try_from(tx_out_public_key)
            .map_err(|e| NewMemoError::Other(format!("invalid tx_out_public_key: {e}")))?;
        let tx_out_public_key = TxOutPublic::from(tx_out_public_key);
        let target_view_public = SubaddressViewPublic::from(*receiving_subaddress_view_public_key);

        let handle = self
            .handle
            .lock()
            .map_err(|_| NewMemoError::Other("memo signer lock poisoned".to_string()))?;

        tokio::task::block_in_place(|| {
            block_on(handle.memo_sign(
                self.sender_subaddress_index,
                &tx_out_public_key,
                &target_view_public,
                &memo_type_bytes,
                memo_data_sans_hmac,
            ))
        })
        .map_err(|e| NewMemoError::Other(format!("hardware wallet memo sign error: {e}")))
    }
}
