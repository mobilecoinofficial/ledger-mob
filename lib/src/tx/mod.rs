// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Transaction APIs
//!
//!

use async_trait::async_trait;
use log::debug;
use std::{cell::RefCell, sync::Arc, time::Duration};
use tokio::sync::Mutex;

use ledger_lib::Device;
use ledger_proto::{ApduBase, ApduReq};

use ledger_mob_apdu::{
    state::{Digest, TxState},
    tx::{TxComplete, TxInfo, TxInfoReq, TxInit, TxSetMessage},
};

use crate::Error;

/// Status word returned by the app for `TxSetMessage` when blind signing is disabled
/// (`0x6d00 | ledger_mob_core::engine::Error::BlindSigningDisabled`)
const BLIND_SIGNING_DISABLED_STATUS: (u8, u8) = (0x6d, 0x11);

mod key_image;
mod memo;
mod memo_signer;
pub use memo_signer::DeviceMemoSigner;
mod ring;
mod subaddress;
mod summary;

/// Configuration for a transaction operation
#[derive(Clone, Debug, PartialEq)]
pub struct TxConfig {
    /// Account index for key derivation
    pub account_index: u32,

    /// Number of memos
    pub num_memos: usize,

    /// Number of rings
    pub num_rings: usize,

    /// APDU request timeout
    pub request_timeout: Duration,

    /// User interaction timeout
    pub user_timeout: Duration,
}

/// Handle to a hardware wallet configured for transaction execution
///
/// See [DeviceHandle::transaction][super::DeviceHandle::transaction] to
/// create a [TransactionHandle]
pub struct TransactionHandle<T: Device> {
    /// Device for communication
    t: Arc<Mutex<T>>,

    /// General transaction configuration
    info: TxConfig,

    /// Transaction state information
    state: RefCell<TransactionState>,
}

struct TransactionState {
    /// Digest computed over transaction inputs
    digest: Digest,

    /// Number of memos
    memo_count: usize,

    /// Number of rings
    ring_count: usize,
}

impl<T: Device + Send> TransactionHandle<T> {
    /// Initialise a new transaction over the provided device
    pub async fn new(info: TxConfig, transport: Arc<Mutex<T>>) -> Result<Self, Error> {
        let mut buff = [0u8; 256];

        let mut t = transport.lock().await;

        // Ensure we're in the idle state
        ensure_idle(&mut *t, info.request_timeout).await?;

        // Setup transaction
        let tx_init = TxInit::new(info.account_index, info.num_rings as u8);
        let r = t
            .request::<TxInfo>(tx_init, &mut buff, info.request_timeout)
            .await?;
        drop(t);

        // TODO: Check the device has entered the Init state
        //Self::check_state(r.state, TxState::Init)?;

        // Return transaction handle
        Ok(Self {
            info,
            t: transport,
            state: RefCell::new(TransactionState {
                digest: r.digest,
                memo_count: 0,
                ring_count: 0,
            }),
        })
    }

    /// Set message for transaction (blind signing), the device rejects this
    /// with [Error::BlindSigningDisabled] unless the user has enabled blind
    /// signing in the app settings (see `AppFlags::BLIND_SIGNING`).
    /// Use [TransactionHandle::set_tx_summary] where available.
    pub async fn set_message(&mut self, m: &[u8]) -> Result<(), Error> {
        let mut buff = [0u8; 256];

        // Build request
        let req = TxSetMessage::new(m);

        // Compute updated transaction digest, this is only committed once the
        // device has accepted the request as the device does not update it for
        // rejected requests (so the caller can enable blind signing and retry)
        let mut digest = self.state.borrow().digest.clone();
        digest.update(&req.hash());

        let mut t = self.t.lock().await;

        // Issue request
        let resp = match t
            .request::<TxInfo>(req, &mut buff, self.info.request_timeout)
            .await
        {
            Ok(v) => v,
            // Blind signing is disabled by default and must be enabled by the user
            Err(ledger_lib::Error::UnknownStatus(a, b))
                if (a, b) == BLIND_SIGNING_DISABLED_STATUS =>
            {
                return Err(Error::BlindSigningDisabled)
            }
            Err(e) => return Err(e.into()),
        };

        // Check state and expected digest
        check_state(resp.state, TxState::Pending)?;
        check_digest(&resp.digest, &digest)?;

        // Update transaction digest
        self.state.borrow_mut().digest = digest;

        Ok(())
    }

    /// Await on-device transaction approval
    ///
    /// Note: the approval prompt remains on the device if this returns
    /// [Error::UserTimeout], call [Self::complete] to cancel the pending
    /// transaction.
    pub async fn await_approval(&mut self, timeout_s: u32) -> Result<(), Error> {
        let mut buff = [0u8; 256];

        for _i in 0..timeout_s {
            // Issue TxInfo request
            let r = self
                .request::<TxInfo>(TxInfoReq {}, &mut buff, self.info.request_timeout)
                .await;

            debug!("awaiting tx approval (state: {:?})", r);

            // Handle responses, waiting for `Ready`, `Denied` or `Error` states
            match r {
                Ok(v) if v.state == TxState::Pending => (),
                Ok(v) if v.state == TxState::Ready => return Ok(()),
                Ok(v) if v.state == TxState::TxDenied => return Err(Error::UserDenied),
                Ok(v) if v.state == TxState::Error => return Err(Error::Engine(0)),
                Ok(v) => return Err(Error::InvalidState(v.state, TxState::Pending)),
                Err(_) => (),
            }

            // Sleep while we wait
            tokio::time::sleep(Duration::from_secs(1)).await;
        }

        Err(Error::UserTimeout)
    }

    /// Signal transaction completion
    ///
    /// This also cancels a transaction that is pending approval (dismissing
    /// the approval prompt), or otherwise incomplete.
    pub async fn complete(mut self) -> Result<(), Error> {
        let mut buff = [0u8; 256];

        let _r = self
            .request::<TxInfo>(TxComplete, &mut buff, self.info.request_timeout)
            .await?;

        Ok(())
    }
}

/// Return the device to an idle state so a new operation can be started,
/// resetting any incomplete (abandoned) transaction.
///
/// This never dismisses a live approval prompt: while a transaction or
/// identity request is pending approval this returns
/// [Error::ApprovalPending] and leaves the device untouched, as the prompt
/// may belong to another handle and can only be resolved by the user (or
/// cancelled by its owner, see [TransactionHandle::complete]).
pub(crate) async fn ensure_idle<T: Device + Send>(
    t: &mut T,
    request_timeout: Duration,
) -> Result<(), Error> {
    let mut buff = [0u8; 256];

    // Fetch the current device state
    let s = t
        .request::<TxInfo>(TxInfoReq {}, &mut buff, request_timeout)
        .await?;

    match s.state {
        // Already idle, nothing to do
        TxState::Init => return Ok(()),
        // Never reset while an approval prompt is displayed
        TxState::Pending | TxState::IdentPending => return Err(Error::ApprovalPending),
        _ => (),
    }

    // Send a TxComplete message to trigger an engine reset
    // (the TxComplete state is considered idle for the purposes of starting a new
    // transaction) TODO(ryan): add a reset message to protocol v2
    let s = t
        .request::<TxInfo>(TxComplete {}, &mut buff, request_timeout)
        .await?;

    // If we failed to swap to an idle state, return an error
    // NOTE: we also check init here because the user can click out of the confirmation screen.
    if s.state != TxState::TxComplete && s.state != TxState::Init {
        return Err(Error::InvalidState(s.state, TxState::TxComplete));
    }

    Ok(())
}

/// Helper to check state when executing transactions
pub(crate) fn check_state(actual: TxState, expected: TxState) -> Result<(), Error> {
    if actual != expected {
        Err(Error::InvalidState(actual, expected))
    } else {
        Ok(())
    }
}

/// Helper to check digest when executing transactions
pub(crate) fn check_digest(actual: &Digest, expected: &Digest) -> Result<(), Error> {
    if expected != actual {
        Err(Error::DigestMismatch)
    } else {
        Ok(())
    }
}

/// Exchange impl on transaction context
#[async_trait]
impl<T: Device + Send> Device for TransactionHandle<T> {
    /// Helper for executing transactions with the device
    async fn request<'a, 'b, RESP: ApduBase<'b>>(
        &mut self,
        request: impl ApduReq<'a> + Send,
        buff: &'b mut [u8],
        timeout: Duration,
    ) -> Result<RESP, ledger_lib::Error> {
        self.t.lock().await.request(request, buff, timeout).await
    }
}
