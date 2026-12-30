// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Handle for connected ledger devices
//!
//! This provides methods for interacting with the device
//! and is generic over [ledger_lib::Device]

use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use ledger_lib::Device;
use ledger_proto::{ApduBase, ApduReq, StatusCode};
use log::debug;
use tokio::sync::Mutex;

use ledger_mob_apdu::{
    app_info::AppFlags,
    ident::{IdentGetReq, IdentResp, IdentSignReq},
    key_image::{KeyImageReq, KeyImageResp},
    prelude::{AppInfoReq, AppInfoResp},
    state::TxState,
    subaddress_keys::{SubaddressKeyReq, SubaddressKeyResp},
    tx::{TxInfo, TxInfoReq},
    wallet_keys::{WalletKeyReq, WalletKeyResp},
};

use mc_account_keys::{PublicAddress, ShortAddressHash};
use mc_core::{
    account::{RingCtAddress, ViewAccount, ViewSubaddress},
    keys::TxOutPublic,
};
use mc_crypto_keys::RistrettoPublic;
use mc_crypto_ring_signature::KeyImage;
use mc_transaction_core::{ring_ct::InputRing, tx::Tx};
use mc_transaction_extra::UnsignedTx;
use mc_transaction_signer::types::TxoSynced;

use crate::{
    account::AccountHandle,
    tx::{ensure_idle, DeviceMemoSigner, TransactionHandle, TxConfig},
    Error,
};

/// MobileCoin handle for a connected ledger [Device].
///
/// This is generic over [Device] types to support different
/// underlying transports / providers
#[derive(Clone)]
pub struct DeviceHandle<T: Device> {
    /// Device handle for communication
    t: Arc<Mutex<T>>,
    /// Timeout for user acknowledgements
    user_timeout_s: usize,
    /// Timeout for APDU requests
    request_timeout_s: usize,
}

/// Create a [DeviceHandle] wrapper from a type implementing [Device]
impl<T: Device> From<T> for DeviceHandle<T> {
    fn from(t: T) -> Self {
        Self {
            t: Arc::new(Mutex::new(t)),
            user_timeout_s: 10,
            request_timeout_s: 2,
        }
    }
}

unsafe impl<T: Device> Send for DeviceHandle<T> {}

#[derive(Clone, Debug, PartialEq)]
pub struct MobAppInfo {
    pub app_name: String,
    pub app_version: String,
    pub protocol_version: u8,
    pub flags: AppFlags,
}

impl<T: Device + Send> DeviceHandle<T> {
    /// Helper to fetch user interaction timeout
    pub fn user_timeout(&self) -> Duration {
        Duration::from_secs(self.user_timeout_s as u64)
    }

    /// Helper to fetch APDU request timeout
    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_s as u64)
    }

    /// Fetch ledger application info
    pub async fn app_info(&mut self) -> Result<MobAppInfo, Error> {
        let mut buff = [0u8; 256];

        debug!("Requesting app info");

        let resp = self
            .request::<AppInfoResp>(AppInfoReq {}, &mut buff, self.request_timeout())
            .await?;

        Ok(MobAppInfo {
            app_name: resp.name.to_string(),
            app_version: resp.version.to_string(),
            protocol_version: resp.proto,
            flags: resp.flags,
        })
    }

    /// Fetch root keys for the provided account index
    pub async fn account_keys(&mut self, account_index: u32) -> Result<ViewAccount, Error> {
        let (mut buff_a, mut buff_b) = ([0u8; 256], [0u8; 256]);

        debug!("Requesting root keys for account: {}", account_index);

        let req = WalletKeyReq::new(account_index);
        let resp = self
            .retry::<WalletKeyResp>(req, &mut buff_a, &mut buff_b)
            .await?;

        Ok(ViewAccount::new(resp.view_private, resp.spend_public))
    }

    /// Fetch subaddress keys for the provided account and subaddress index
    pub async fn subaddress_keys(
        &mut self,
        account_index: u32,
        subaddress_index: u64,
    ) -> Result<ViewSubaddress, Error> {
        let (mut buff_a, mut buff_b) = ([0u8; 256], [0u8; 256]);

        debug!(
            "Requesting subaddress keys for account: {}, subaddress: {}",
            account_index, subaddress_index
        );

        let req = SubaddressKeyReq::new(account_index, subaddress_index);
        let resp = self
            .retry::<SubaddressKeyResp>(req, &mut buff_a, &mut buff_b)
            .await?;

        Ok(ViewSubaddress {
            view_private: resp.view_private,
            spend_public: resp.spend_public,
        })
    }

    /// Resolve a key image for a given tx_out
    pub async fn key_image(
        &mut self,
        account_index: u32,
        subaddress_index: u64,
        tx_public_key: RistrettoPublic,
    ) -> Result<KeyImage, Error> {
        let (mut buff_a, mut buff_b) = ([0u8; 256], [0u8; 256]);

        debug!(
            "Resolving key image for account: {}, subaddress: {}, tx_public_key: {}",
            account_index, subaddress_index, tx_public_key
        );

        let req = KeyImageReq::new(account_index, subaddress_index, tx_public_key.into());
        let resp = self
            .retry::<KeyImageResp>(req, &mut buff_a, &mut buff_b)
            .await?;

        Ok(resp.key_image)
    }

    /// Helper to retry for requests requiring user approval
    // TODO: fix apdu lifetimes so we don't need multiple buffers here / can return
    // immediate errors
    async fn retry<'a, ANS: ApduBase<'a>>(
        &mut self,
        req: impl ApduReq<'_> + Clone + Send,
        buff_a: &'a mut [u8],
        buff_b: &'a mut [u8],
    ) -> Result<ANS, Error> {
        // First request, may succeed or require approval
        if let Ok(v) = self
            .request::<ANS>(req.clone(), buff_a, self.request_timeout())
            .await
        {
            return Ok(v);
        };

        // Poll on app unlock state
        wait_unlocked(&self.t, self.request_timeout(), self.user_timeout()).await?;

        // Re-issue request
        let resp = self
            .request::<ANS>(req.clone(), buff_b, self.request_timeout())
            .await?;

        Ok(resp)
    }

    /// Fetch a handle to a specific on-device account by SLIP-0010 index
    pub async fn account(&mut self, account_index: u32) -> AccountHandle<T> {
        // TODO: prompt device to generate / cache account keys for re-use

        // Return wrapped handle
        AccountHandle {
            account_index,
            user_timeout: self.user_timeout(),
            t: self.t.clone(),
        }
    }

    /// Get a TransactionHandle which can be used by external callers to drive
    /// the transaction signing state-machine manually. This is useful for
    /// memo signing.
    pub async fn transaction_handle(
        &self,
        account_index: u32,
        num_memos: usize,
        num_rings: usize,
        approval_timeout_s: u32,
    ) -> Result<TransactionHandle<T>, Error> {
        TransactionHandle::new(
            TxConfig {
                account_index,
                num_memos,
                num_rings,
                request_timeout: self.request_timeout(),
                user_timeout: Duration::from_secs(approval_timeout_s as u64),
            },
            self.t.clone(),
        )
        .await
    }

    /// Create a [DeviceMemoSigner] for signing authenticated sender memos
    /// as the provided sender address.
    ///
    /// This checks that `sender_address` matches the device subaddress at
    /// `sender_subaddress_index` (returning [Error::AddressMismatch] if not),
    /// then starts a device transaction for memo signing. Only the view and
    /// spend public keys are checked, fog information in the address is
    /// taken as provided.
    ///
    /// Fetching the device subaddress keys requires the device to be
    /// unlocked, as for [Self::subaddress_keys].
    pub async fn memo_signer(
        &mut self,
        account_index: u32,
        sender_subaddress_index: u64,
        sender_address: &PublicAddress,
        approval_timeout_s: u32,
    ) -> Result<DeviceMemoSigner<T>, Error> {
        // Check the device subaddress matches the requested sender address
        let subaddress = self
            .subaddress_keys(account_index, sender_subaddress_index)
            .await?;
        if *sender_address.view_public_key() != subaddress.view_public_key()
            || *sender_address.spend_public_key() != subaddress.spend_public_key()
        {
            return Err(Error::AddressMismatch);
        }

        // Start a device transaction for memo signing. The number of memos
        // is not used by the device, and no rings are signed with this
        // handle (a new transaction is started to sign the resulting tx).
        let handle = self
            .transaction_handle(account_index, 0, 0, approval_timeout_s)
            .await?;

        Ok(DeviceMemoSigner::new(
            handle,
            sender_subaddress_index,
            ShortAddressHash::from(sender_address),
        ))
    }

    /// Sign an unsigned transaction object using the device
    ///
    /// If this fails after the device transaction has been started (for
    /// example with [Error::UserTimeout] or [Error::UserDenied]) the device
    /// transaction is cancelled, dismissing any pending approval prompt, so
    /// the call can be retried.
    pub async fn transaction(
        &mut self,
        account_index: u32,
        approval_timeout_s: u32,
        unsigned: UnsignedTx,
    ) -> Result<(Tx, Vec<TxoSynced>), Error> {
        // Start device transaction
        debug!("Starting transaction");
        let mut signer = self
            .transaction_handle(account_index, 0, unsigned.rings.len(), approval_timeout_s)
            .await?;

        // NOTE: memos are signed prior to building the UnsignedTx, in a
        // separate device transaction, see [crate::tx::DeviceMemoSigner].

        // Build the digest for ring signing
        debug!("Building TX digest");
        let (signing_data, summary, unblinding, digest) =
            unsigned.get_signing_data(&mut rand::rng()).unwrap();

        debug!(
            "Using extended digest: {:02x?}",
            signing_data.mlsag_signing_digest
        );

        let r: Result<_, Error> = async {
            // Load transaction summary
            debug!("Loading tx summary");
            signer
                .set_tx_summary(unsigned.block_version, &digest.0, &summary, &unblinding)
                .await?;

            // Await transaction approval
            signer.await_approval(approval_timeout_s).await?;

            // Sign rings
            debug!("Executing signing operation");
            let signature = signing_data.sign(&unsigned.rings, &signer, &mut rand::rng())?;

            Ok(signature)
        }
        .await;

        let signature = match r {
            Ok(v) => v,
            Err(e) => {
                // Cancel the device transaction on failure, so a timed out
                // approval prompt (or partially complete transaction) is not
                // left on the device to block the next operation.
                debug!("Transaction failed ({e}), cancelling");
                if let Err(e) = signer.complete().await {
                    debug!("Failed to cancel transaction: {e}");
                }

                return Err(e);
            }
        };

        debug!("Signing complete");

        // Signal completion to app
        signer.complete().await?;

        // Map key images to real inputs via public key
        let mut txos = vec![];
        for (i, r) in unsigned.rings.iter().enumerate() {
            let tx_out_public_key = match r {
                InputRing::Signable(r) => r.members[r.real_input_index].public_key,
                InputRing::Presigned(_) => panic!("Pre-signed rings unsupported"),
            };

            txos.push(TxoSynced {
                tx_out_public_key: TxOutPublic::from(
                    RistrettoPublic::try_from(&tx_out_public_key).unwrap(),
                ),
                key_image: signature.ring_signatures[i].key_image,
            });
        }

        // Buld transaction object
        let tx = Tx {
            prefix: unsigned.tx_prefix.clone(),
            signature,
            // TODO: where should this come from?
            fee_map_digest: vec![],
        };

        Ok((tx, txos))
    }

    /// Execute and identity challenge and response
    ///
    /// This resets any incomplete device transaction prior to issuing the
    /// request, and returns [Error::ApprovalPending] if an approval prompt
    /// is already displayed on the device.
    ///
    /// `approval_timeout_s` is how long to wait for the user to approve the
    /// request on the device. The URI and challenge are shown in full over
    /// several pages, so allow time to read these. If this elapses
    /// [Error::UserTimeout] is returned and the approval prompt is left on
    /// the device for the user to dismiss.
    pub async fn identity(
        &mut self,
        index: u32,
        uri: &str,
        challenge: &[u8],
        approval_timeout_s: u32,
    ) -> Result<(VerifyingKey, [u8; 64]), Error> {
        let mut buff = [0u8; 256];

        debug!("Executing identity challenge");

        // Ensure we're in the idle state, identity requests are rejected
        // while a transaction is in progress (for example, following an
        // abandoned memo signing session, see [DeviceMemoSigner]).
        {
            let mut t = self.t.lock().await;
            ensure_idle(&mut *t, self.request_timeout()).await?;
        }

        // Issue signing request
        let req = IdentSignReq::new(index, uri, challenge);
        let resp = self
            .request::<TxInfo>(req, &mut buff, self.user_timeout())
            .await?;

        if resp.state != TxState::IdentPending {
            return Err(Error::InvalidState(resp.state, TxState::IdentPending));
        }

        // Await user approval, polling once a second
        let n = approval_timeout_s.max(1);
        for i in 0..n {
            let resp = self
                .request::<TxInfo>(TxInfoReq, &mut buff, self.request_timeout())
                .await?;

            match resp.state {
                TxState::IdentApproved => break,
                TxState::IdentPending if i + 1 < n => {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                TxState::IdentPending => return Err(Error::UserTimeout),
                _ => return Err(Error::UserDenied),
            }
        }

        // Fetch identity response
        let resp = self
            .request::<IdentResp>(IdentGetReq, &mut buff, self.request_timeout())
            .await?;

        let public_key =
            VerifyingKey::from_bytes(&resp.public_key).map_err(|_| Error::InvalidKey)?;

        Ok((public_key, resp.signature))
    }

    /// Ensure a device is in the Init state prior to starting a transaction / operation.
    pub async fn reset(&mut self, timeout: Duration) -> Result<(), Error> {
        // NOTE: this refuses to reset a device with an approval pending,
        // see [ensure_idle]
        let mut t = self.t.lock().await;
        ensure_idle(&mut *t, timeout).await
    }
}

/// Re-export [Device] trait for MobileCoin [DeviceHandle]
#[async_trait]
impl<T: Device + Send> Device for DeviceHandle<T> {
    async fn request<'a, 'b, RESP: ApduBase<'b>>(
        &mut self,
        request: impl ApduReq<'a> + Send,
        buff: &'b mut [u8],
        timeout: Duration,
    ) -> Result<RESP, ledger_lib::Error> {
        self.t.lock().await.request(request, buff, timeout).await
    }
}

/// Poll the device until the user approves wallet sync (unlocking the app),
/// returning [Error::UserTimeout] if this does not occur within `user_timeout`.
///
/// The device is only locked for the duration of each request, so other
/// handles are not blocked while waiting on the user.
pub(crate) async fn wait_unlocked<T: Device>(
    t: &Mutex<T>,
    request_timeout: Duration,
    user_timeout: Duration,
) -> Result<(), Error> {
    let mut buff = [0u8; 256];
    let attempts = user_timeout.as_secs().max(1);

    for i in 0..attempts {
        let r = t
            .lock()
            .await
            .request::<AppInfoResp>(AppInfoReq {}, &mut buff, request_timeout)
            .await
            .map(|info| info.flags.contains(AppFlags::UNLOCKED))
            .map_err(Error::from);

        match r {
            Ok(true) => return Ok(()),
            Ok(false) => (),
            // The device refuses commands while the approval screen is
            // displayed, this means we are still waiting on the user.
            Err(e) if is_command_not_accepted(&e) => (),
            Err(e) => return Err(e),
        }

        if i + 1 < attempts {
            debug!("Waiting for user approval: {}s", i);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    Err(Error::UserTimeout)
}

/// Status word returned by the app for requests that require user approval
/// (`0x6d00 | ledger_mob_core::engine::Error::ApprovalPending`)
const SW_APPROVAL_PENDING: (u8, u8) = (0x6d, 0x0c);

/// Check whether an error is the device deferring a request pending user
/// approval, in which case this has not been executed and may be re-issued.
pub(crate) fn is_approval_required(e: &Error) -> bool {
    match e {
        // Empty (success) response when the approval screen is first displayed
        Error::Transport(ledger_lib::Error::Status(StatusCode::Ok)) => true,
        // Engine error where the approval screen is already displayed
        Error::Transport(ledger_lib::Error::UnknownStatus(a, b)) => {
            (*a, *b) == SW_APPROVAL_PENDING || is_command_not_accepted(e)
        }
        _ => false,
    }
}

/// Status word returned by the device for a command received while it is busy
/// with another one, for example while an approval screen is displayed.
const SW_COMMAND_NOT_ACCEPTED: (u8, u8) = (0x69, 0x01);

/// Check whether an error is the device refusing a command because it is busy.
fn is_command_not_accepted(e: &Error) -> bool {
    matches!(
        e,
        Error::Transport(ledger_lib::Error::UnknownStatus(a, b))
            if (*a, *b) == SW_COMMAND_NOT_ACCEPTED
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_not_accepted_is_detected() {
        let busy = Error::Transport(ledger_lib::Error::UnknownStatus(0x69, 0x01));
        assert!(is_command_not_accepted(&busy));

        // Other status words and other errors are still fatal.
        let other = Error::Transport(ledger_lib::Error::UnknownStatus(0x6d, 0x0c));
        assert!(!is_command_not_accepted(&other));
        assert!(!is_command_not_accepted(&Error::UserTimeout));
    }

    #[test]
    fn approval_required_is_detected() {
        for e in [
            ledger_lib::Error::Status(StatusCode::Ok),
            ledger_lib::Error::UnknownStatus(0x6d, 0x0c),
            ledger_lib::Error::UnknownStatus(0x69, 0x01),
        ] {
            assert!(is_approval_required(&Error::Transport(e)));
        }

        // The request may have been executed, or failed for another reason
        for e in [
            ledger_lib::Error::Timeout,
            ledger_lib::Error::UnknownStatus(0x6d, 0x01),
        ] {
            assert!(!is_approval_required(&Error::Transport(e)));
        }
    }
}
