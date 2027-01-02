// Copyright (c) 2022-2023 The MobileCoin Foundation

//! The [Engine] provides functionality required by hardware wallets.
//!
//! This handles [Event] inputs and returns [Output] responses to the caller,
//! see [apdu][crate::apdu] for APDU protocol / encoding specifications.

use core::ptr::addr_of_mut;

use heapless::Vec;
use ledger_mob_apdu::tx::TxOnetimeKey;
use rand_core::CryptoRng;
use strum::{Display, EnumIter, EnumString, EnumVariantNames};
use zeroize::Zeroize;

use mc_core::{
    account::{Account, PublicSubaddress, RingCtAddress, ShortAddressHash},
    keys::{SubaddressViewPublic, TxOutPublic},
    slip10::{wallet_path, Slip10Key},
    subaddress::Subaddress,
};
use mc_crypto_keys::{
    CompressedRistrettoPublic, KexReusablePrivate, RistrettoPrivate, RistrettoPublic,
};
#[cfg(feature = "memo")]
use mc_crypto_memo_mac::compute_category1_hmac;
use mc_crypto_ring_signature::{onetime_keys::recover_onetime_private_key, KeyImage};
#[cfg(feature = "summary")]
pub use mc_transaction_summary::{TotalKind, TransactionEntity, TxSummaryUnblindingReport};
pub use mc_transaction_types::{BlockVersion, TokenId};

use crate::helpers::sign_authority;

mod function;
pub use function::Function;

mod event;
pub use event::Event;

//mod digest;
pub use ledger_mob_apdu::state::Digest as TxDigest;

mod output;
pub use output::Output;

mod error;
pub use error::Error;

mod ring;
pub use ring::{RingState, RESP_SIZE, RING_SIZE};

mod fog;
pub use fog::{FogCert, FogId};

#[cfg(feature = "ident")]
mod ident;
#[cfg(feature = "ident")]
use ident::Ident;
#[cfg(feature = "ident")]
pub use ident::IdentState;

#[cfg(feature = "summary")]
mod summary;
#[cfg(feature = "summary")]
use summary::OutputAddress;
#[cfg(feature = "summary")]
pub use summary::SummaryState;

use crate::helpers::digest_public_address;

/// Maximum ring message size
const MSG_SIZE: usize = 32;

/// Maximum number of records per summary
#[cfg(feature = "summary")]
const MAX_RECORDS: usize = 16;

/// Engine internal state enumeration
#[derive(Copy, Clone, PartialEq, Debug, EnumString, Display, EnumVariantNames, EnumIter)]
pub enum State {
    /// Idle state, no transaction running
    Init,

    /// Identity request pending approval
    Ident(IdentState),

    /// Transaction init, building memos
    BuildMemos(usize),
    /// Ready to set transaction message
    SetMessage,
    /// Loading TxSummary for verification
    #[cfg(feature = "summary")]
    Summary(SummaryState),
    /// Transaction pending user approval
    Pending,
    /// Ready to start ring signing
    Ready,
    /// Signing ring(s)
    SignRing(RingState),
    /// Transaction denied / aborted
    Deny,
    /// Transaction failed
    Error,
    /// Transaction complete
    Complete,
}

impl State {
    /// Check whether the current state should be considered idle (no current operations or pending approvals)
    pub fn is_idle(&self) -> bool {
        matches!(
            self,
            State::Init
                | State::Complete
                | State::Error
                | State::Ident(IdentState::Approved | IdentState::Denied)
        )
    }
}

/// [Engine] provides hardware-independent support for MobileCoin wallet operations
///
pub struct Engine<DRV: Driver, RNG: CryptoRng> {
    state: State,
    unlocked: bool,

    /// Blind signing enable, off by default (MOB-2026-M2)
    blind_signing: bool,

    account_index: u32,
    num_rings: usize,

    digest: TxDigest,

    message: Vec<u8, MSG_SIZE>,

    /// Number of rings started in this transaction, at most `num_rings`
    ring_count: usize,

    function: Function,

    drv: DRV,
    rng: RNG,
}

/// [`Driver`] trait provides platform support for [`Engine`] instances
pub trait Driver {
    /// SLIP-0010 derivation for ed25519 keys
    fn slip10_derive_ed25519(&self, path: &[u32]) -> Slip10Key;
}

impl<T: Driver> Driver for &mut T {
    fn slip10_derive_ed25519(&self, path: &[u32]) -> Slip10Key {
        T::slip10_derive_ed25519(self, path)
    }
}

/// Default system RNG for [`Engine`] instances (requires `std` feature)
#[cfg(feature = "std")]
pub type DefaultRng = rand_core::UnwrapErr<getrandom::SysRng>;

#[cfg(feature = "std")]
impl<DRV: Driver> Engine<DRV, DefaultRng> {
    /// Create a new transaction engine instance with the provided driver,
    /// using the system RNG ([DefaultRng])
    pub const fn new(drv: DRV) -> Self {
        Self::new_with_rng(drv, rand_core::UnwrapErr(getrandom::SysRng))
    }
}

impl<DRV: Driver, RNG: CryptoRng> Engine<DRV, RNG> {
    /// Create a new transaction engine instance with the provided driver and rng
    pub const fn new_with_rng(drv: DRV, rng: RNG) -> Self {
        Self {
            state: State::Init,
            unlocked: false,
            blind_signing: false,
            message: Vec::new(),
            account_index: 0,
            digest: TxDigest::new(),
            num_rings: 0,
            function: Function::new(),
            ring_count: 0,
            rng,
            drv,
        }
    }

    /// Initialise an uninitialised engine instance
    /// pointer, another adventure in stack frame reduction
    /// TODO: add checks that init and new_with_rng match
    /// # Safety
    /// per-field init is okay so long as we init _all_ fields
    pub unsafe fn init(p: *mut Self, drv: DRV, rng: RNG) {
        addr_of_mut!((*p).state).write(State::Init);
        addr_of_mut!((*p).unlocked).write(false);
        addr_of_mut!((*p).blind_signing).write(false);
        addr_of_mut!((*p).message).write(Vec::new());
        addr_of_mut!((*p).account_index).write(0);
        addr_of_mut!((*p).digest).write(TxDigest::new());
        addr_of_mut!((*p).num_rings).write(0);
        addr_of_mut!((*p).function).write(Function::new());
        addr_of_mut!((*p).ring_count).write(0);
        addr_of_mut!((*p).rng).write(rng);
        addr_of_mut!((*p).drv).write(drv);
    }

    /// Handle incoming transaction events
    // TODO: rejections / timeouts / failure case for transaction aborted half way through?
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn update(&mut self, evt: &Event) -> Result<Output, Error> {
        #[cfg(feature = "log")]
        log::debug!("event: {:02x?}", evt);

        // Reject any new transaction or identity request while approval is pending (MOB-2026-H2, V-001, V-003)
        // This is checked prior to the digest update so a rejected event cannot alter the digest bound to the pending approval.
        match (self.state, evt) {
            // Allowed (idle) states for TxInit and IdentSign events
            (s, Event::TxInit { .. } | Event::IdentSign { .. }) if s.is_idle() => (),
            // Explicitly reject TxInit or IdentSign while approval is pending
            (
                State::Pending | State::Ident(IdentState::Pending),
                Event::TxInit { .. } | Event::IdentSign { .. },
            ) => return Err(Error::ApprovalPending),
            // Also reject TxInit or IdentSign from any other states
            (_, Event::TxInit { .. } | Event::IdentSign { .. }) => return Err(Error::InvalidState),
            // Validate blind signing requests prior to the digest update, a rejected
            // request must not alter the digest so the host can correct this and retry.
            (State::SetMessage | State::BuildMemos(..), Event::TxSetMessage(m)) => {
                // Reject blind signing unless enabled by the user (MOB-2026-M2)
                if !self.blind_signing {
                    return Err(Error::BlindSigningDisabled);
                }
                // Check message length (MOB-2026-L7)
                if m.len() != MSG_SIZE {
                    return Err(Error::InvalidLength);
                }
            }
            // Memo HMACs are an authenticated-sender oracle, so require the same user approval as
            // key requests (MOB-2026-M3). Checked prior to the digest update so a rejected request
            // does not desynchronise the digest from the host, which retries after unlock.
            #[cfg(feature = "memo")]
            (State::BuildMemos(_), Event::TxSignMemo { .. }) if !self.unlocked => {
                return Err(Error::ApprovalPending)
            }
            _ => (),
        }

        // Update state digest (only applied for mutating events, and never while a transaction or identity request is pending
        // approval, so an unexpected event from the host cannot alter the digest bound to the on-screen request)
        let pending = matches!(
            self.state,
            State::Pending | State::Ident(IdentState::Pending)
        );
        if let (false, Some(h)) = (pending, evt.hash()) {
            self.digest.update(&h);
        }

        // Handle events
        // TODO: handle repeated events in expected state to mitigate retransmission
        // due to loss of ACK/responses via unreliable channels.
        match (self.state, evt) {
            // Empty event, do nothing
            (_, Event::None) => (),

            // Fetch wallet keys
            (_, Event::GetWalletKeys { account_index }) => {
                // Check for unlock state
                if !self.unlocked {
                    return Err(Error::ApprovalPending);
                }

                let mut account = self.get_account(*account_index);

                let spend_public = account.spend_public_key();
                let view_private = account.view_private_key().clone();
                account.zeroize();

                return Ok(Output::WalletKeys {
                    account_index: *account_index,
                    spend_public,
                    view_private,
                });
            }

            // Fetch subaddress keys
            (
                _,
                Event::GetSubaddressKeys {
                    account_index,
                    subaddress_index,
                },
            ) => {
                // Check for unlock state
                if !self.unlocked {
                    return Err(Error::ApprovalPending);
                }

                let mut account = self.get_account(*account_index);
                let mut subaddress = account.subaddress(*subaddress_index);
                account.zeroize();

                let spend_public = subaddress.spend_public_key();
                let view_private = subaddress.view_private_key().clone();
                subaddress.view_private.zeroize();
                subaddress.spend_private.zeroize();

                return Ok(Output::SubaddressKeys {
                    account_index: *account_index,
                    subaddress_index: *subaddress_index,
                    spend_public,
                    view_private,
                });
            }

            // Compute key image for a given subaddress and tx_public_key
            (
                _,
                Event::GetKeyImage {
                    account_index,
                    subaddress_index,
                    txout_public_key,
                },
            ) => {
                // Check for unlock state
                if !self.unlocked {
                    return Err(Error::ApprovalPending);
                }

                let r = self.get_key_image(
                    *account_index,
                    *subaddress_index,
                    txout_public_key.as_ref(),
                );

                return Ok(r);
            }

            // Fetch a random value
            (_, Event::GetRandom) => {
                let mut value = [0xab; 32];
                self.rng.fill_bytes(&mut value);

                return Ok(Output::RandomValue { value });
            }

            // Request identity proof
            #[cfg(feature = "ident")]
            (
                s,
                Event::IdentSign {
                    ident_index,
                    ident_uri,
                    challenge,
                },
                // Reject new identity requests if engine is not idle or approval is pending (MOB-2026-H2, V-003)
            ) if s.is_idle() => {
                // Setup identity context, returning the reason a request
                // is refused so the host can report this
                if let Err(e) = self.function.ident_init(*ident_index, ident_uri, challenge) {
                    self.state = State::Error;
                    return Err(e);
                }

                // Re-seed digest so approval is bound to this request
                self.digest = TxDigest::from_random(&mut self.rng);

                // Move to pending state
                self.state = State::Ident(IdentState::Pending);
            }

            // Derive identity and sign the provided challenge
            #[cfg(feature = "ident")]
            (State::Ident(s), Event::IdentGet) => {
                // Check approval state (MOB-02, MOB-05)
                match s {
                    IdentState::Pending => return Err(Error::ApprovalPending),
                    IdentState::Denied => return Err(Error::IdentRejected),
                    IdentState::Approved => (),
                }

                // Fetch signed identity
                let r = self.get_signed_ident(s);

                // Reset engine state
                self.function.clear();
                self.state = State::Init;

                // Return result
                return r;
            }

            // Initialise transaction with private key (account index) and the number of rings to be used
            // NOTE: transactions can only be initialised from idle states (Init, Complete, Error).
            (
                s,
                Event::TxInit {
                    account_index,
                    num_rings,
                },
                // Reject any new transaction if the engine is not idle or approval is pending (MOB-2026-H2, V-001)
            ) if s.is_idle() => {
                // Set common transaction information
                self.account_index = *account_index;
                self.num_rings = *num_rings as usize;
                self.ring_count = 0;
                self.digest = TxDigest::from_random(&mut self.rng);

                // TODO: start timeout for transaction completion

                // Set initial tx state and ensure function is
                // clear so prior report cannot be reused.
                self.state = State::BuildMemos(0);
                self.function.clear();
                self.message.clear();
            }
            // Reject transaction initialization in any other state (MOB-2026-H2, V-001, V-003)
            // NOTE: this is unreachable due to filtering above, but we'll keep the explicit rejection for clarity.
            (_, Event::TxInit { .. }) => return Err(Error::InvalidState),

            // Sign memos for the transaction
            #[cfg(feature = "memo")]
            (
                State::BuildMemos(n),
                Event::TxSignMemo {
                    subaddress_index,
                    tx_public_key,
                    receiver_view_public,
                    kind,
                    payload,
                },
                // Reject memo signing if the engine is locked (MOB-2026-M3)
            ) if self.is_unlocked() => {
                // NOTE: these must be signed prior to the summary construction,
                // so must be allowed prior to transaction approval.

                // Perform memo signing
                let r = self.memo_sign(
                    *subaddress_index,
                    tx_public_key,
                    receiver_view_public,
                    kind,
                    payload,
                );

                // Update memo counter. There is no condition under which the
                // application can sign enough memos for this to overflow,
                // the counter saturates rather than panicking if it ever
                // does (MOB-06.10, MOB-2026-L1.11)
                self.state = State::BuildMemos(n.saturating_add(1));

                // Return HMAC
                return Ok(r);
            }

            // Set transaction message (direct, bypasses TxSummary verification)
            // NOTE: only reachable when blind signing is enabled, see check above (MOB-2026-M2)
            (State::SetMessage | State::BuildMemos(..), Event::TxSetMessage(m)) => {
                // Check message length (MOB-2026-L7)
                // NOTE: already rejected prior to the digest update, retained as a backstop
                if m.len() != MSG_SIZE {
                    return Err(Error::InvalidLength);
                }
                // Set message value
                self.message.clear();
                self.message
                    .extend_from_slice(m)
                    .map_err(|_| Error::InvalidLength)?;

                self.state = State::Pending;
            }

            // Start transaction summary
            #[cfg(feature = "summary")]
            (
                State::SetMessage | State::BuildMemos(..),
                Event::TxSummaryInit {
                    message,
                    block_version,
                    num_outputs,
                    num_inputs,
                },
            ) => {
                return self.tx_summary_init(message, *block_version, *num_outputs, *num_inputs);
            }
            // Update transaction summary (pass summary events to summarizer)
            #[cfg(feature = "summary")]
            (
                State::Summary(_),
                Event::TxSummaryAddOutput { .. }
                | Event::TxSummaryAddOutputUnblinding { .. }
                | Event::TxSummaryAddInput { .. }
                | Event::TxSummaryBuild { .. },
            ) => {
                return self.tx_summary_update(evt);
            }

            // Host cancellation of a pending transaction
            (State::Pending, Event::TxComplete) => {
                self.deny();
            }

            // Pending user approval (tbd, expect changes when TxSummary lands)
            (State::Pending, _) => {
                // No change, reply with pending state
            }

            // Start ring signing operation
            (
                State::Ready | State::SignRing(..),
                Event::TxRingInit {
                    ring_size,
                    value,
                    token_id,
                    subaddress_index,
                    real_index,
                    onetime_private_key,
                },
            ) => {
                return self.ring_init(
                    *ring_size,
                    *value,
                    *token_id,
                    *subaddress_index,
                    *real_index,
                    onetime_private_key.clone(),
                );
            }

            // Update ring signature (pass events to ring signer)
            (
                State::SignRing(..),
                Event::TxSetBlinding { .. }
                | Event::TxAddTxout(..)
                | Event::TxSign
                | Event::TxGetKeyImage
                | Event::TxGetResponse { .. },
            ) => {
                return self.ring_update(evt);
            }

            // Complete transaction
            (_, Event::TxComplete) => {
                // Clear sign context
                self.function.clear();

                // Return to init state
                self.state = State::Complete;
            }

            // Fetch transaction state / information
            (_, Event::TxGetInfo) => (),

            // Handle unexpected events
            _e => {
                #[cfg(feature = "log")]
                log::error!("Unexpected event in state {:?}: {:02x?}", self.state, _e);

                return Err(Error::UnexpectedEvent);
            }
        }

        // Default to returning updated state
        Ok(Output::State {
            state: self.state,
            digest: self.digest.clone(),
        })
    }

    /// Fetch current engine state
    pub fn state(&self) -> State {
        self.state
    }

    /// Fetch an [`Account`] instance for a given wallet index
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn get_account(&self, account_index: u32) -> Account {
        let path = wallet_path(account_index);
        let seed = self.drv.slip10_derive_ed25519(&path);
        let a = Account::from(&seed);

        // Clear seed following use (MOB-01.4)
        drop(seed);

        a
    }

    /// Fetch a Subaddress instance for a given wallet and subaddress index
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn get_subaddress(
        &self,
        account_index: u32,
        subaddress_index: u64,
        fog_id: FogId,
    ) -> OutputAddress {
        let mut account = self.get_account(account_index);
        let mut subaddress = account.subaddress(subaddress_index);

        // Zeroize private account keys (MOB-01.x)
        account.zeroize();

        let sig: Option<[u8; 64]> = match fog_id {
            FogId::None => None,
            _ => Some(sign_authority(&subaddress.view_private, fog_id.spki())).map(|v| v.into()),
        };

        let p = PublicSubaddress::from(&subaddress);

        // Zeroize private subaddress keys (MOB-01.x)
        subaddress.view_private.zeroize();
        subaddress.spend_private.zeroize();

        let short_hash = digest_public_address(
            &p,
            fog_id.url(),
            sig.as_ref().map(|v| &v[..]).unwrap_or(&[]),
        );

        OutputAddress {
            short_hash,
            address: p,
            fog_id,
            fog_sig: sig,
        }
    }

    /// Check whether engine is unlocked (ie. key requests and scanning have been approved)
    pub fn is_unlocked(&self) -> bool {
        self.unlocked
    }

    /// Unlock the engine (allowing key requests and scanning)
    pub fn unlock(&mut self) {
        self.unlocked = true;
    }

    /// Lock the engine (requires approval for key requests and scanning)
    pub fn lock(&mut self) {
        // Lock engine on timeout (MOB-04)
        self.unlocked = false;
    }

    /// Check whether blind signing (`TxSetMessage`) is enabled
    pub fn blind_signing_enabled(&self) -> bool {
        self.blind_signing
    }

    /// Enable or disable blind signing, this is disabled by default and
    /// must only be enabled by explicit user action on the device.
    ///
    /// Disabling blind signing cancels any blind transaction awaiting
    /// approval, transactions using the summary flow are not affected.
    pub fn set_blind_signing(&mut self, enabled: bool) {
        self.blind_signing = enabled;

        if !enabled && self.pending_blind() {
            self.deny();
        }
    }

    /// Check whether a blind transaction (message set directly, without
    /// a verified summary) is awaiting approval
    fn pending_blind(&self) -> bool {
        self.state == State::Pending && self.report().is_none()
    }

    /// Fetch the current state digest, used to bind approvals to
    /// the request displayed to the user
    pub fn digest(&self) -> &TxDigest {
        &self.digest
    }

    /// Approve a pending transaction (advances state to `State::Ready`)
    ///
    /// `expected` is the digest captured when the approval UI was shown,
    /// if this no longer matches the pending transaction is denied.
    /// Blind transactions are also denied if blind signing is not enabled.
    pub fn approve(&mut self, expected: &TxDigest) {
        if let State::Pending = self.state {
            let blind_disabled = self.pending_blind() && !self.blind_signing;

            if &self.digest == expected && !blind_disabled {
                self.state = State::Ready;
            } else {
                self.deny();
            }
        }
    }

    /// Deny a pending transaction
    pub fn deny(&mut self) {
        self.function.clear();
        self.state = State::Deny;
    }

    /// Reset engine state
    pub fn reset(&mut self) {
        self.function.clear();
        self.state = State::Init;
    }

    /// Fetch progress for non-interactive states (summary, ring signing)
    pub fn progress(&self) -> Option<usize> {
        match self.state {
            #[cfg(feature = "summary")]
            State::Summary(_) => self.function.summarizer_ref().map(|v| v.progress()),
            State::SignRing(_) => self
                .function
                .ring_signer_ref()
                // `ring_count` includes the ring in progress
                .map(|v| {
                    let ring = self.ring_count.saturating_sub(1);
                    compute_ring_progress(v.progress(), ring, self.num_rings)
                }),
            _ => None,
        }
    }

    /// Fetch message for transactions in progress
    pub fn message(&self) -> Option<&[u8]> {
        if self.message.len() == 32 {
            Some(&self.message)
        } else {
            None
        }
    }

    /// Return report if available
    #[cfg(feature = "summary")]
    pub fn report(&self) -> Option<&TxSummaryUnblindingReport<MAX_RECORDS>> {
        self.function.summarizer_ref().map(|v| v.report())
    }

    /// Noop report if summary feature is disabled
    #[cfg(not(feature = "summary"))]
    pub fn report(&self) -> Option<()> {
        None
    }

    /// Resolve address if available
    #[cfg(feature = "summary")]
    pub fn address(&self, h: &ShortAddressHash) -> Option<&OutputAddress> {
        self.function.summarizer_ref().and_then(|v| v.address(h))
    }

    /// Noop report if summary feature is disabled
    #[cfg(not(feature = "summary"))]
    pub fn address(&self, _h: &ShortAddressHash) -> Option<&OutputAddress> {
        None
    }

    #[cfg_attr(feature = "noinline", inline(never))]
    fn get_key_image(
        &self,
        account_index: u32,
        subaddress_index: u64,
        txout_public_key: &RistrettoPublic,
    ) -> Output {
        let mut account = self.get_account(account_index);
        let mut subaddress = account.subaddress(subaddress_index);

        let onetime_private_key = recover_onetime_private_key(
            txout_public_key,
            account.view_private_key().as_ref(),
            subaddress.spend_private_key().as_ref(),
        );

        // Zeroize keys
        account.zeroize();
        subaddress.view_private.zeroize();
        subaddress.spend_private.zeroize();

        Output::KeyImage {
            account_index,
            subaddress_index,
            key_image: KeyImage::from(&onetime_private_key),
        }
    }

    /// Return ident info if available
    #[cfg(feature = "ident")]
    pub fn ident(&self) -> Option<&Ident> {
        match self.state {
            State::Ident(IdentState::Pending) => (),
            _ => return None,
        }

        self.function.ident_ref()
    }

    /// Approve or deny a pending identity request, updating the [IdentState]
    ///
    /// `expected` is the digest captured when the approval UI was shown,
    /// if this no longer matches the pending request is denied.
    #[cfg(feature = "ident")]
    pub fn ident_approve(&mut self, approve: bool, expected: &TxDigest) -> bool {
        if let State::Ident(IdentState::Pending) = self.state {
            if approve && &self.digest == expected {
                self.state = State::Ident(IdentState::Approved);
                true
            } else {
                self.function.clear();
                self.state = State::Ident(IdentState::Denied);
                false
            }
        } else {
            false
        }
    }

    #[cfg(feature = "ident")]
    #[cfg_attr(feature = "noinline", inline(never))]
    fn get_signed_ident(&mut self, s: IdentState) -> Result<Output, Error> {
        // Retrieve identity context
        let ident = match self.function.ident_ref() {
            Some(v) => v,
            None => {
                return Err(Error::InvalidState);
            }
        };

        #[cfg(feature = "log")]
        log::debug!("ident get, state: {:?}", s);

        // Ensure identity request has been approved
        if s != IdentState::Approved {
            return Err(Error::ApprovalPending);
        }

        // Compute identity object
        let path = ident.path();
        let mut private_key = self.drv.slip10_derive_ed25519(&path);
        let resp = ident.compute(&private_key);

        // Zeroize private key (MOB-01.5)
        private_key.zeroize();

        Ok(resp)
    }

    // Sign the provided memo, returning an `Output::MemoHmac` on success
    #[cfg_attr(feature = "noinline", inline(never))]
    fn memo_sign(
        &mut self,
        subaddress_index: u64,
        tx_out_public_key: &TxOutPublic,
        receiver_view_public: &SubaddressViewPublic,
        kind: &[u8; 2],
        payload: &[u8; 48],
    ) -> Output {
        // Fetch default subaddress
        let mut account = self.get_account(self.account_index);
        let mut sender_subaddr = account.subaddress(subaddress_index);

        // KX using sender default subaddress spend private and receiver subaddress view public
        // (allowing the receiver to reverse this _if_ they know the sender)
        let shared_secret = RistrettoPrivate::key_exchange(
            sender_subaddr.spend_private_key().as_ref(),
            receiver_view_public.as_ref(),
        );

        // Zeroize private keys (MOB-01.2)
        account.zeroize();
        sender_subaddr.view_private.zeroize();
        sender_subaddr.spend_private.zeroize();

        // TODO: check memo is supported type (no MEMO_TYPE_BYTES exported from core just yet)

        // Build HMAC
        // - this is a deterministic value so it can be generated by the sender with knowledge of the
        //   receiver, and the receiver with knowledge of the sender, but not by other parties.
        // - `tx_out_public_key` is unique to a given TxOut avoiding collisions for a transaction
        //   between the same parties with the same memo kind and payload.
        let tx_out_public_key: &RistrettoPublic = tx_out_public_key.as_ref();
        let hmac_value = compute_category1_hmac(
            shared_secret.as_ref(),
            &CompressedRistrettoPublic::from(tx_out_public_key),
            *kind,
            payload,
        );

        // Return HMAC
        Output::MemoHmac {
            state: self.state,
            digest: self.digest.clone(),
            hmac: hmac_value,
        }
    }

    /// Initialise ring signing context
    #[cfg_attr(feature = "noinline", inline(never))]
    fn ring_init(
        &mut self,
        ring_size: u8,
        value: u64,
        token_id: u64,
        subaddress_index: u64,
        real_index: u8,
        onetime_private_key: Option<TxOnetimeKey>,
    ) -> Result<Output, Error> {
        // Reject rings beyond the count declared in `TxInit`. This bounds the
        // ring counter (and thus the progress arithmetic) by a host-declared
        // `u8`, so neither can overflow. Checked before any key derivation
        // so there is nothing to zeroize on failure (MOB-06.1, MOB-2026-L1.11)
        if self.ring_count >= self.num_rings {
            #[cfg(feature = "log")]
            log::error!("all {} declared rings already started", self.num_rings);

            self.function.clear();
            self.state = State::Error;
            return Err(Error::RingInitFailed);
        }
        self.ring_count += 1;

        // Preload keys for onetime_private_key recovery on real input
        let mut account = self.get_account(self.account_index);
        let mut subaddress = account.subaddress(subaddress_index);

        #[cfg(feature = "log")]
        log::info!("using subaddress {}: {:#?}", subaddress_index, subaddress);

        // Setup ring signer context
        let ctx = self.function.ring_signer_init(
            ring_size as usize,
            real_index as usize,
            account.view_private_key(),
            subaddress.spend_private_key(),
            value,
            &self.message,
            token_id,
            onetime_private_key,
        );

        // Zeroize keys
        account.zeroize();
        subaddress.view_private.zeroize();
        subaddress.spend_private.zeroize();

        // Handle errors
        match ctx {
            Ok(v) => v,
            Err(e) => {
                #[cfg(feature = "log")]
                log::error!("ring init failed: {:?}", e);

                self.function.clear();
                self.state = State::Error;
                return Err(e);
            }
        };

        self.state = State::SignRing(RingState::Init);

        Ok(Output::State {
            state: self.state,
            digest: self.digest.clone(),
        })
    }

    /// Update ring signing context
    #[cfg_attr(feature = "noinline", inline(never))]
    fn ring_update(&mut self, evt: &Event) -> Result<Output, Error> {
        let ring_signer = match self.function.ring_signer() {
            Some(s) => s,
            _ => {
                self.state = State::Error;
                return Err(Error::UnexpectedEvent);
            }
        };

        let (state, output) = match ring_signer.update(evt, &mut self.rng) {
            Ok(v) => v,
            Err(e) => {
                #[cfg(feature = "log")]
                log::warn!("ring update failed: {:?}", e);

                self.state = State::Error;
                return Err(e);
            }
        };

        // Update engine with new ring signing state
        self.state = State::SignRing(state);

        // Return output or state
        match output {
            Output::None => Ok(Output::State {
                state: self.state,
                digest: self.digest.clone(),
            }),
            _ => Ok(output),
        }
    }

    /// Initialise transaction summary context
    #[cfg(feature = "summary")]
    #[cfg_attr(feature = "noinline", inline(never))]
    fn tx_summary_init(
        &mut self,
        message: &[u8; 32],
        block_version: u32,
        num_outputs: u32,
        num_inputs: u32,
    ) -> Result<Output, Error> {
        // Check streaming message length
        // (note transaction message hash is set later, incoming
        // message is only used for txsummary generation)

        use mc_core::consts::CHANGE_SUBADDRESS_INDEX;

        if message.len() > self.message.capacity() {
            return Err(Error::InvalidLength);
        }

        // Reject unsupported block versions instead of panicking, checked
        // before any key derivation so there is nothing to zeroize on failure
        // (MOB-2026-L1.2, V-012)
        let block_version = match BlockVersion::try_from(block_version) {
            Ok(v) => v,
            Err(_) => {
                #[cfg(feature = "log")]
                log::error!("unsupported block version: {}", block_version);

                self.function.clear();
                self.state = State::Error;
                return Err(Error::SummaryInitFailed);
            }
        };

        let mut account = self.get_account(self.account_index);
        let change_subaddress =
            PublicSubaddress::from(&account.subaddress(CHANGE_SUBADDRESS_INDEX));

        // Setup summarizer context
        if let Err(e) = self.function.summarizer_init(
            message,
            block_version,
            num_outputs as usize,
            num_inputs as usize,
            account.view_private_key(),
            &change_subaddress,
        ) {
            #[cfg(feature = "log")]
            log::error!("summarizer init failed: {:?}", e);

            account.zeroize();

            self.function.clear();
            self.state = State::Error;
            return Err(e);
        }

        self.state = State::Summary(SummaryState::Init);
        account.zeroize();

        Ok(Output::State {
            state: self.state,
            digest: self.digest.clone(),
        })
    }

    /// Update summary context
    #[cfg(feature = "summary")]
    #[cfg_attr(feature = "noinline", inline(never))]
    fn tx_summary_update(&mut self, evt: &Event) -> Result<Output, Error> {
        // Fetch summarizer context
        let summarizer = match self.function.summarizer() {
            Some(s) => s,
            _ => {
                self.state = State::Error;
                return Err(Error::UnexpectedEvent);
            }
        };

        // Handle events
        let r = match evt {
            Event::TxSummaryAddOutput {
                masked_amount,
                target_key,
                public_key,
                associated_to_input_rules,
            } => summarizer.add_output_summary(
                masked_amount.as_ref(),
                target_key,
                public_key,
                *associated_to_input_rules,
            ),
            Event::TxSummaryAddOutputUnblinding {
                unmasked_amount,
                address,
                fog_info,
                tx_private_key,
            } => summarizer.add_output_unblinding(
                unmasked_amount,
                address.as_ref(),
                fog_info.as_ref().map(|(id, sig)| (*id, sig)),
                tx_private_key.as_ref(),
            ),
            Event::TxSummaryAddInput {
                pseudo_output_commitment,
                input_rules_digest,
                unmasked_amount,
            } => summarizer.add_input(
                *pseudo_output_commitment,
                *input_rules_digest,
                unmasked_amount,
            ),
            Event::TxSummaryBuild {
                fee,
                tombstone_block,
            } => {
                let mut message = [0u8; 32];
                let r = summarizer.finalize(*fee, *tombstone_block, &mut message);

                // If the summariser succeeded, write the digest to the message buffer
                if r.is_ok() {
                    self.message.clear();
                    let _ = self.message.extend_from_slice(&message);
                }

                r
            }
            // Unhandled event
            _ => {
                self.state = State::Error;
                return Err(Error::UnexpectedEvent);
            }
        };

        // Check results
        match r {
            // On complete, move to tx pending state
            Ok(SummaryState::Complete) => self.state = State::Pending,
            // Otherwise, update summary state
            Ok(state) => self.state = State::Summary(state),
            // Or handle errors
            Err(e) => {
                #[cfg(feature = "log")]
                log::warn!("summary update failed: {:?}", e);

                self.state = State::Error;
                return Err(e);
            }
        }

        // Return state information
        Ok(Output::State {
            state: self.state,
            digest: self.digest.clone(),
        })
    }
}

fn compute_ring_progress(current: usize, ring: usize, total_rings: usize) -> usize {
    // Check to avoid divide by zero (MOB-06.2)
    if (current == 0 && ring == 0) || total_rings == 0 {
        return 0;
    }

    // The engine bounds `ring` below `total_rings` and `current` by 100,
    // saturate and clamp regardless so this can neither overflow nor
    // exceed 100% (MOB-2026-L1.11)
    let t = current.saturating_add(ring.saturating_mul(100));
    let v = t / total_rings;

    v.min(100)
}

#[cfg(test)]
mod test {
    extern crate std;

    use core::mem::MaybeUninit;
    use strum::IntoEnumIterator;

    use mc_core::{account::RingCtAddress, subaddress::Subaddress};
    use mc_crypto_keys::{RistrettoPrivate, RistrettoPublic};
    use mc_crypto_ring_signature::{
        onetime_keys::{recover_onetime_private_key, recover_public_subaddress_spend_key},
        CompressedCommitment, CurveScalar, MlsagVerify, Scalar,
    };
    use mc_util_from_random::FromRandom;

    use super::*;

    use ledger_mob_tests::mlsag::RingMLSAGParameters;

    lazy_static::lazy_static! {
        pub static ref PRIVATE_KEY: RistrettoPrivate = RistrettoPrivate::from_random(&mut rand::rng());

        /// Mocked out test values, only for state tests
        pub static ref TESTS: [(State, Event); 4] = [
            (State::Init, Event::TxInit{ account_index: 0, num_rings: 13 }),

            (State::SetMessage, Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 32]).unwrap())),

            (State::Ready, Event::TxRingInit{ ring_size: RING_SIZE as u8, value: 100, token_id: 10, real_index: 3, subaddress_index: 8, onetime_private_key: None }),

            (State::SignRing(RingState::Init), Event::TxSetBlinding{ blinding: Scalar::random(&mut rand::rng()), output_blinding: Scalar::random(&mut rand::rng())}),

            #[cfg(nyet)]
            (State::BuildRing, Event::TxAddTxout(ReducedTxOut{
                public_key: CompressedRistrettoPublic::from(&PRIVATE_KEY),
                target_key: CompressedRistrettoPublic::from(&PRIVATE_KEY),
                commitment: CompressedCommitment::default(),
            })),
        ];
    }

    /// Driver implementation for test use
    pub struct TestDriver {
        /// BIP39 Mnemonic derived seed
        pub seed: [u8; 32],
    }

    impl TestDriver {
        /// Create a new test driver with a random seed
        pub fn new() -> Self {
            Self {
                seed: rand::random(),
            }
        }

        /// Fetch an account from the seeded test driver
        pub fn account(&self) -> Account {
            let path = wallet_path(0);
            let key = slip10_ed25519::derive_ed25519_private_key(&self.seed, &path);
            Account::from(&Slip10Key::from_raw(key))
        }
    }

    /// Driver impl for test use
    impl Driver for TestDriver {
        fn slip10_derive_ed25519(&self, path: &[u32]) -> Slip10Key {
            let d = slip10_ed25519::derive_ed25519_private_key(&self.seed, path);
            Slip10Key::from_raw(d)
        }
    }

    /// Step through valid events and states
    #[test]
    fn valid_events() {
        let mut e = Engine::new(TestDriver::new());

        // TESTS includes a blind signing request
        e.set_blind_signing(true);

        for (_state, evt) in &*TESTS {
            // Fire expected event
            let r = e.update(evt);

            // Check response is okay
            assert!(r.is_ok(), "event {evt:?} failed, error response: {r:?}");
        }
    }

    /// Setup an engine with a blind transaction pending approval
    fn pending_engine(message: &[u8]) -> Engine<TestDriver, DefaultRng> {
        let mut e = Engine::new(TestDriver::new());
        e.set_blind_signing(true);

        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");

        e.update(&Event::TxSetMessage(
            heapless::Vec::from_slice(message).unwrap(),
        ))
        .expect("Set message");

        assert_eq!(e.state(), State::Pending);

        e
    }

    /// A pending transaction cannot be replaced by the host
    #[test]
    fn pending_rejects_tx_init() {
        let mut e = pending_engine(&[0xaa; 32]);
        let digest = e.digest().clone();

        let r = e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        });
        assert_eq!(r, Err(Error::ApprovalPending));

        // Further mutating events are ignored while pending
        let _ = e.update(&Event::TxSetMessage(
            heapless::Vec::from_slice(&[0xbb; 32]).unwrap(),
        ));

        assert_eq!(e.state(), State::Pending);
        assert_eq!(e.digest(), &digest);
        assert_eq!(e.message(), Some(&[0xaa; 32][..]));

        // Approval with the captured digest still succeeds
        e.approve(&digest);
        assert_eq!(e.state(), State::Ready);
    }

    /// Approval with a stale digest denies the transaction
    #[test]
    fn approve_stale_digest_denies() {
        let mut e = pending_engine(&[0xaa; 32]);

        e.approve(&TxDigest::new());
        assert_eq!(e.state(), State::Deny);

        // Ring signing is not available after denial
        let r = e.update(&Event::TxRingInit {
            ring_size: RING_SIZE as u8,
            value: 100,
            token_id: 0,
            real_index: 0,
            subaddress_index: 0,
            onetime_private_key: None,
        });
        assert_eq!(r, Err(Error::UnexpectedEvent));
    }

    /// The host may cancel (but not replace) a pending transaction
    #[test]
    fn pending_tx_complete_cancels() {
        let mut e = pending_engine(&[0xaa; 32]);
        let digest = e.digest().clone();

        e.update(&Event::TxComplete).expect("Cancel transaction");
        assert_eq!(e.state(), State::Deny);

        // Approval following cancellation has no effect
        e.approve(&digest);
        assert_eq!(e.state(), State::Deny);
    }

    /// Blind signing is disabled by default and rejected without altering state or digest (MOB-2026-M2)
    #[test]
    fn blind_signing_disabled_by_default() {
        let mut e = Engine::new(TestDriver::new());
        assert!(!e.blind_signing_enabled());

        let r = e
            .update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");
        let (state, digest) = match r {
            Output::State { state, digest } => (state, digest),
            _ => panic!("Unexpected response: {r:?}"),
        };
        assert_eq!(state, State::BuildMemos(0));

        let msg = Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 32]).unwrap());

        // Rejected, with no change to state, message or digest
        assert_eq!(e.update(&msg), Err(Error::BlindSigningDisabled));
        assert_eq!(e.state(), State::BuildMemos(0));
        assert_eq!(e.message(), None);
        assert_eq!(e.digest(), &digest);

        // Repeated requests are rejected in the same way
        assert_eq!(e.update(&msg), Err(Error::BlindSigningDisabled));
        assert_eq!(e.state(), State::BuildMemos(0));
        assert_eq!(e.digest(), &digest);

        // Pending state is unreachable, approval has no effect
        e.approve(&digest);
        assert_eq!(e.state(), State::BuildMemos(0));
    }

    /// Blind signing is accepted once enabled, and rejected again once disabled (MOB-2026-M2)
    #[test]
    fn blind_signing_enable_disable() {
        let init = Event::TxInit {
            account_index: 0,
            num_rings: 1,
        };
        let msg = Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 32]).unwrap());

        let mut e = Engine::new(TestDriver::new());

        e.set_blind_signing(true);
        assert!(e.blind_signing_enabled());

        e.update(&init).expect("Init transaction");
        e.update(&msg).expect("Set message");
        assert_eq!(e.state(), State::Pending);
        assert_eq!(e.message(), Some(&[0xaa; 32][..]));

        // The setting persists across transaction resets
        e.set_blind_signing(false);
        e.reset();
        assert!(!e.blind_signing_enabled());

        e.update(&init).expect("Init transaction");
        assert_eq!(e.update(&msg), Err(Error::BlindSigningDisabled));

        // Re-enable and retry within the same transaction
        e.set_blind_signing(true);
        e.reset();
        e.update(&init).expect("Init transaction");
        e.update(&msg).expect("Set message");
        assert_eq!(e.state(), State::Pending);
    }

    /// Blind messages must be exactly 32 bytes (MOB-2026-L7)
    #[test]
    fn blind_message_length() {
        let mut e = Engine::new(TestDriver::new());
        e.set_blind_signing(true);

        let r = e
            .update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");
        let mut digest = match r {
            Output::State { digest, .. } => digest,
            _ => panic!("Unexpected response: {r:?}"),
        };

        // Rejected, with no change to state or digest
        for n in [0, 1, 31, 33, 64] {
            let evt = Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 64][..n]).unwrap());
            assert_eq!(e.update(&evt), Err(Error::InvalidLength), "length {n}");
            assert_eq!(e.state(), State::BuildMemos(0));
            assert_eq!(e.digest(), &digest, "length {n}");
        }

        // A following valid request is accepted, the digest only covers this
        // request so the host can retry after a rejection
        let evt = Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 32]).unwrap());
        let r = e.update(&evt).expect("Set message");
        assert_eq!(e.state(), State::Pending);
        assert_eq!(r.digest(), Some(digest.update(&evt.hash().unwrap())));
    }

    /// Disabling blind signing cancels a blind transaction awaiting approval (MOB-2026-M2)
    #[test]
    fn blind_signing_disable_denies_pending() {
        let mut e = pending_engine(&[0xaa; 32]);
        let digest = e.digest().clone();

        // Re-enabling has no effect on the pending transaction
        e.set_blind_signing(true);
        assert_eq!(e.state(), State::Pending);

        // Disabling cancels the pending transaction
        e.set_blind_signing(false);
        assert!(!e.blind_signing_enabled());
        assert_eq!(e.state(), State::Deny);

        // ...which can no longer be approved
        e.approve(&digest);
        assert_eq!(e.state(), State::Deny);
    }

    /// Disabling blind signing only affects blind transactions awaiting approval (MOB-2026-M2)
    #[test]
    fn blind_signing_disable_other_states() {
        let mut e = Engine::new(TestDriver::new());
        e.set_blind_signing(true);

        e.set_blind_signing(false);
        assert_eq!(e.state(), State::Init);

        e.set_blind_signing(true);
        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");

        e.set_blind_signing(false);
        assert_eq!(e.state(), State::BuildMemos(0));

        // Approved blind transactions are not cancelled
        let mut e = pending_engine(&[0xaa; 32]);
        let digest = e.digest().clone();
        e.approve(&digest);
        assert_eq!(e.state(), State::Ready);

        e.set_blind_signing(false);
        assert_eq!(e.state(), State::Ready);
    }

    /// The summary flow does not depend on blind signing, including after a rejected blind request (MOB-2026-M2)
    #[cfg(feature = "summary")]
    #[test]
    fn summary_flow_unaffected_by_blind_signing_disabled() {
        let mut e = Engine::new(TestDriver::new());
        assert!(!e.blind_signing_enabled());

        let r = e
            .update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");
        let mut digest = match r {
            Output::State { digest, .. } => digest,
            _ => panic!("Unexpected response: {r:?}"),
        };

        // Rejected blind request, host falls back to the summary flow
        let blind = Event::TxSetMessage(heapless::Vec::from_slice(&[0xaa; 32]).unwrap());
        assert_eq!(e.update(&blind), Err(Error::BlindSigningDisabled));

        let evt = Event::TxSummaryInit {
            message: [0xbb; 32],
            block_version: 3,
            num_outputs: 1,
            num_inputs: 1,
        };
        let r = e.update(&evt).expect("Init summary");

        // Digest only covers accepted events
        assert_eq!(r.digest(), Some(digest.update(&evt.hash().unwrap())));
        assert_eq!(r.state(), Some(State::Summary(SummaryState::Init)));
    }

    /// Unsupported block versions are rejected with an error rather than a
    /// panic, and the engine can be re-used afterwards (MOB-2026-L1.2, V-012)
    #[test]
    fn summary_init_rejects_bad_block_version() {
        let mut e = Engine::new(TestDriver::new());

        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");

        let evt = Event::TxSummaryInit {
            message: [0xbb; 32],
            block_version: 99,
            num_outputs: 1,
            num_inputs: 1,
        };
        assert_eq!(e.update(&evt), Err(Error::SummaryInitFailed));
        assert_eq!(e.state(), State::Error);

        // Error is idle, so a new transaction is accepted
        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");
        assert_eq!(e.state(), State::BuildMemos(0));
    }

    /// Declared input / output counts are bounded so host-chosen values cannot
    /// wrap the progress arithmetic (MOB-2026-L1.4)
    #[test]
    fn summary_init_rejects_oversized_counts() {
        let cases = [
            (MAX_RECORDS as u32 + 1, 1),
            (1, summary::MAX_INPUTS as u32 + 1),
            (u32::MAX, u32::MAX),
        ];

        for (num_outputs, num_inputs) in cases {
            let mut e = Engine::new(TestDriver::new());
            e.update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");

            let evt = Event::TxSummaryInit {
                message: [0xbb; 32],
                block_version: 3,
                num_outputs,
                num_inputs,
            };
            assert_eq!(
                e.update(&evt),
                Err(Error::SummaryInitFailed),
                "outputs: {num_outputs} inputs: {num_inputs}"
            );
            assert_eq!(e.state(), State::Error);
        }

        // Maximum legal counts are accepted
        let mut e = Engine::new(TestDriver::new());
        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");
        e.update(&Event::TxSummaryInit {
            message: [0xbb; 32],
            block_version: 3,
            num_outputs: MAX_RECORDS as u32,
            num_inputs: summary::MAX_INPUTS as u32,
        })
        .expect("Init summary");
        assert_eq!(e.state(), State::Summary(SummaryState::Init));
    }

    /// Unknown instructions are an error, not a panic (MOB-2026-L1.1, V-002)
    #[test]
    fn parse_unknown_ins_is_error() {
        use ledger_mob_apdu::ApduError;

        assert!(matches!(
            Event::parse(0xff, &[]),
            Err(ApduError::InvalidVariant)
        ));
        assert!(matches!(
            Event::parse(0xff, &[0u8; 64]),
            Err(ApduError::InvalidVariant)
        ));
    }

    /// A pending identity request cannot be replaced by the host (MOB-2026-H2, V-003)
    #[cfg(feature = "ident")]
    #[test]
    fn ident_pending_rejects_ident_sign() {
        let mut e = Engine::new(TestDriver::new());

        let req = |uri: &str| Event::IdentSign {
            ident_index: 0,
            ident_uri: heapless::String::try_from(uri).unwrap(),
            challenge: heapless::Vec::from_slice(&[0xaa; 32]).unwrap(),
        };

        e.update(&req("ssh://a.com")).expect("Ident request");
        assert_eq!(e.state(), State::Ident(IdentState::Pending));
        let digest = e.digest().clone();

        let r = e.update(&req("ssh://b.com"));
        assert_eq!(r, Err(Error::ApprovalPending));
        assert_eq!(
            e.ident().map(|i| i.identity_uri.as_str()),
            Some("ssh://a.com")
        );

        // Approval with a stale digest is a denial
        e.ident_approve(true, &TxDigest::new());
        assert_eq!(e.state(), State::Ident(IdentState::Denied));

        // New request, approval with the captured digest succeeds
        e.update(&req("ssh://a.com")).expect("Ident request");
        let digest2 = e.digest().clone();
        assert_ne!(digest, digest2);

        e.ident_approve(true, &digest2);
        assert_eq!(e.state(), State::Ident(IdentState::Approved));
    }

    /// An identity request the device can not display is refused with the
    /// reason, rather than a generic error, and does not block later requests
    #[cfg(feature = "ident")]
    #[test]
    fn ident_sign_invalid_text_rejected() {
        let mut e = Engine::new(TestDriver::new());

        let req = |uri: &str| Event::IdentSign {
            ident_index: 0,
            ident_uri: heapless::String::try_from(uri).unwrap(),
            challenge: heapless::Vec::from_slice(&[0xaa; 32]).unwrap(),
        };

        for uri in ["ssh://a\nb", "ssh://a.com ", ""] {
            assert_eq!(e.update(&req(uri)), Err(Error::InvalidText), "{uri:?}");
            assert_eq!(e.state(), State::Error);
            assert!(e.ident().is_none());
        }

        e.update(&req("ssh://a.com")).expect("Ident request");
        assert_eq!(e.state(), State::Ident(IdentState::Pending));
    }

    #[test]
    fn ident_pending_freezes_digest() {
        let mut e = Engine::new(TestDriver::new());
        e.update(&Event::IdentSign {
            ident_index: 0,
            ident_uri: heapless::String::try_from("ssh://a.com").unwrap(),
            challenge: heapless::Vec::from_slice(&[0xaa; 32]).unwrap(),
        })
        .unwrap();
        let before = e.digest().clone();
        assert!(e
            .update(&Event::TxSetMessage(
                heapless::Vec::from_slice(&[0xbb; 32]).unwrap(),
            ))
            .is_err());
        assert_eq!(e.digest(), &before);
        assert!(e.ident_approve(true, &before));
    }

    /// Build a raw `IdentSignReq` payload with arbitrary field lengths
    fn raw_ident_sign(buff: &mut [u8], uri_len: usize, challenge_len: usize) -> usize {
        buff[..4].copy_from_slice(&1u32.to_le_bytes());
        buff[4] = uri_len as u8;
        buff[5] = challenge_len as u8;
        buff[6] = 0;
        buff[7] = 0;
        buff[8..][..uri_len].fill(b'a');
        buff[8 + uri_len..][..challenge_len].fill(0xaa);
        8 + uri_len + challenge_len
    }

    /// Over-long identity requests are rejected at parse time rather than
    /// panicking in the (infallible) APDU to event conversion
    #[test]
    fn ident_sign_too_long_rejected() {
        use ledger_mob_apdu::{
            ident::{IdentSignReq, IDENT_MAX_CHALLENGE_LEN, IDENT_MAX_URI_LEN},
            ApduError, ApduStatic,
        };

        let mut buff = [0u8; 256];

        // Maximum lengths are accepted
        let n = raw_ident_sign(&mut buff, IDENT_MAX_URI_LEN, IDENT_MAX_CHALLENGE_LEN);
        match Event::parse(IdentSignReq::INS, &buff[..n]) {
            Ok(Event::IdentSign {
                ident_uri,
                challenge,
                ..
            }) => {
                assert_eq!(ident_uri.len(), IDENT_MAX_URI_LEN);
                assert_eq!(challenge.len(), IDENT_MAX_CHALLENGE_LEN);
            }
            r => panic!("unexpected parse result: {r:?}"),
        }

        // Over-long URI (fits the APDU, exceeds the engine buffer)
        let n = raw_ident_sign(&mut buff, IDENT_MAX_URI_LEN + 1, 32);
        assert!(matches!(
            Event::parse(IdentSignReq::INS, &buff[..n]),
            Err(ApduError::InvalidLength)
        ));

        // Much longer URI, up to the APDU payload limit
        let n = raw_ident_sign(&mut buff, 200, 32);
        assert!(matches!(
            Event::parse(IdentSignReq::INS, &buff[..n]),
            Err(ApduError::InvalidLength)
        ));

        // Over-long challenge
        let n = raw_ident_sign(&mut buff, 32, IDENT_MAX_CHALLENGE_LEN + 1);
        assert!(matches!(
            Event::parse(IdentSignReq::INS, &buff[..n]),
            Err(ApduError::InvalidLength)
        ));
    }

    /// Over-long or truncated messages are rejected at parse time rather than
    /// panicking in the (infallible) APDU to event conversion
    #[test]
    fn tx_set_message_too_long_rejected() {
        use ledger_mob_apdu::{
            tx::{TxSetMessage, TX_MESSAGE_MAX_LEN},
            ApduError, ApduStatic,
        };

        let mut buff = [0u8; 256];

        // Truncated header
        assert!(matches!(
            Event::parse(TxSetMessage::INS, &buff[..3]),
            Err(ApduError::InvalidLength)
        ));

        // Truncated body
        buff[0] = 32;
        assert!(matches!(
            Event::parse(TxSetMessage::INS, &buff[..4 + 31]),
            Err(ApduError::InvalidLength)
        ));

        // Maximum length is accepted
        buff[0] = TX_MESSAGE_MAX_LEN as u8;
        match Event::parse(TxSetMessage::INS, &buff) {
            Ok(Event::TxSetMessage(m)) => assert_eq!(m.len(), TX_MESSAGE_MAX_LEN),
            r => panic!("unexpected parse result: {r:?}"),
        }

        // Over-long message
        buff[0] = (TX_MESSAGE_MAX_LEN + 1) as u8;
        assert!(matches!(
            Event::parse(TxSetMessage::INS, &buff),
            Err(ApduError::InvalidLength)
        ));
    }

    /// Ensure we're handling unexpected events
    #[test]
    fn invalid_events() {
        for (okay_state, evt) in &*TESTS {
            let mut e = Engine::new(TestDriver::new());

            // Fire the same event to every other state
            for state in State::iter() {
                if state == *okay_state {
                    continue;
                }

                match (state, evt) {
                    // Only init once (because this causes a state reset)
                    (State::Init, Event::TxInit { .. }) => (),
                    (_, Event::TxInit { .. }) => continue,
                    // Skip correct state
                    (state, _) if state == *okay_state => continue,
                    _ => (),
                }

                // Fire incorrect event
                let r = e.update(evt);

                // Check engine reports event error
                assert_eq!(r, Err(Error::UnexpectedEvent));
            }
        }
    }

    #[test]
    fn ring_progress() {
        let tests = &[
            (0, 0, 2, 0),
            (50, 0, 2, 25),
            (100, 0, 2, 50),
            (0, 1, 2, 50),
            (50, 1, 2, 75),
            (100, 1, 2, 100),
            (0, 2, 2, 100),
            // Out of range values clamp rather than panicking (MOB-2026-L1.11)
            (100, 2, 2, 100),
            (100, 5, 1, 100),
            (usize::MAX, usize::MAX, 1, 100),
            (50, 1, 0, 0),
        ];

        for (c, r, t, e) in tests {
            let p = compute_ring_progress(*c, *r, *t);
            assert_eq!(p, *e, "progress error ({}.{}/{})", *r, *c, *t);
        }
    }

    /// Rings beyond the count declared in `TxInit` are refused, so the ring
    /// counter is bounded by a host-declared `u8` (MOB-2026-L1.11)
    #[test]
    fn ring_init_rejects_undeclared_rings() {
        let ring_init = Event::TxRingInit {
            ring_size: RING_SIZE as u8,
            value: 100,
            token_id: 0,
            real_index: 0,
            subaddress_index: 0,
            onetime_private_key: None,
        };

        // Setup an approved blind transaction declaring `num_rings`
        let ready_engine = |num_rings: u8| {
            let mut e = Engine::new(TestDriver::new());
            e.set_blind_signing(true);

            e.update(&Event::TxInit {
                account_index: 0,
                num_rings,
            })
            .expect("Init transaction");
            e.update(&Event::TxSetMessage(
                heapless::Vec::from_slice(&[0xaa; 32]).unwrap(),
            ))
            .expect("Set message");

            let digest = e.digest().clone();
            e.approve(&digest);
            assert_eq!(e.state(), State::Ready);

            e
        };

        for num_rings in 0..=3u8 {
            let mut e = ready_engine(num_rings);

            // Every declared ring is accepted
            for n in 0..num_rings {
                e.update(&ring_init)
                    .unwrap_or_else(|err| panic!("init ring {n}/{num_rings}: {err:?}"));
                assert_eq!(e.state(), State::SignRing(RingState::Init));
                assert!(e.progress().unwrap() <= 100);
            }

            // The next is refused, failing the transaction
            assert_eq!(
                e.update(&ring_init),
                Err(Error::RingInitFailed),
                "ring {num_rings}/{num_rings}"
            );
            assert_eq!(e.state(), State::Error);

            // Error is idle, so a new transaction is accepted
            e.update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");
        }
    }

    /// Check engine rejects key requests while locked
    #[test]
    fn lock_unlock() {
        let mut e = Engine::new(TestDriver::new());

        // Locked, return pending message
        let r = e.update(&Event::GetWalletKeys { account_index: 0 });
        assert_eq!(r, Err(Error::ApprovalPending));

        let r = e.update(&Event::GetSubaddressKeys {
            account_index: 0,
            subaddress_index: 1,
        });
        assert_eq!(r, Err(Error::ApprovalPending));

        // Unlock engine
        e.unlock();

        // Unlocked, return view account and subaddress keys
        let r = e
            .update(&Event::GetWalletKeys { account_index: 0 })
            .unwrap();
        assert!(matches!(r, Output::WalletKeys { .. }));

        let r = e
            .update(&Event::GetSubaddressKeys {
                account_index: 0,
                subaddress_index: 1,
            })
            .unwrap();
        assert!(matches!(r, Output::SubaddressKeys { .. }));
    }

    /// Build a memo signing event with random keys
    #[cfg(feature = "memo")]
    fn memo_event() -> Event {
        let public = || RistrettoPublic::from(&RistrettoPrivate::from_random(&mut rand::rng()));

        Event::TxSignMemo {
            subaddress_index: 0,
            tx_public_key: public().into(),
            receiver_view_public: public().into(),
            kind: [0x01, 0x00],
            payload: [0xaa; 48],
        }
    }

    /// Check memo signing requires an unlocked engine (MOB-2026-M3)
    #[cfg(feature = "memo")]
    #[test]
    fn memo_sign_requires_unlock() {
        let mut e = Engine::new(TestDriver::new());
        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");
        assert_eq!(e.state(), State::BuildMemos(0));

        // Locked, return pending message
        let evt = memo_event();
        assert_eq!(e.update(&evt), Err(Error::ApprovalPending));
        assert_eq!(e.state(), State::BuildMemos(0));

        // Unlock engine
        e.unlock();

        // Unlocked, return HMAC and count memo
        let r = e.update(&evt).unwrap();
        assert!(matches!(r, Output::MemoHmac { .. }));
        assert_eq!(e.state(), State::BuildMemos(1));

        // Locking the engine again blocks further memos
        e.lock();
        assert_eq!(e.update(&memo_event()), Err(Error::ApprovalPending));
        assert_eq!(e.state(), State::BuildMemos(1));
    }

    /// Check a rejected memo request does not alter the transaction digest,
    /// so the host can retry the same request after approval (MOB-2026-M3)
    #[cfg(feature = "memo")]
    #[test]
    fn memo_sign_locked_preserves_digest() {
        let mut e = Engine::new(TestDriver::new());
        e.update(&Event::TxInit {
            account_index: 0,
            num_rings: 1,
        })
        .expect("Init transaction");

        let mut expected = e.digest().clone();
        let evt = memo_event();

        // Rejected requests leave the digest unchanged, however many are sent
        for _ in 0..3 {
            assert_eq!(e.update(&evt), Err(Error::ApprovalPending));
            assert_eq!(e.digest(), &expected);
        }

        // The retried request is applied exactly once
        e.unlock();
        let r = e.update(&evt).unwrap();
        let Output::MemoHmac { digest, .. } = r else {
            panic!("Unexpected response: {r:?}");
        };
        assert_eq!(&digest, expected.update(&evt.hash().unwrap()));
        assert_eq!(e.digest(), &expected);
    }

    use mc_util_test_helper::{RngType, SeedableRng};

    // `sign` should return a signature with correct key image.
    // see: [`mc_crypto_ring_signature::mlsag::mlsag_tests`]
    #[test]
    fn test_sign() {
        let _ = simplelog::TermLogger::init(
            log::LevelFilter::Debug,
            Default::default(),
            simplelog::TerminalMode::Mixed,
            simplelog::ColorChoice::Auto,
        );

        let seed = [0u8; 32];
        let mut rng: RngType = SeedableRng::from_seed(seed);
        let pseudo_output_blinding = Scalar::random(&mut rng);

        let drv = TestDriver::new();
        let account = drv.account();

        let params =
            RingMLSAGParameters::random(&account, RING_SIZE - 1, pseudo_output_blinding, &mut rng);

        // Setup engine
        let mut e = MaybeUninit::uninit();
        let mut engine = unsafe {
            Engine::init(e.as_mut_ptr(), drv, rng);
            e.assume_init()
        };

        // Blind signing is required to set the message directly
        engine.set_blind_signing(true);

        // Initialise new transaction
        let r = engine
            .update(&Event::TxInit {
                account_index: 0,
                num_rings: 1,
            })
            .expect("Init transaction");

        let mut digest = match r {
            Output::State { digest, .. } => digest,
            _ => panic!("Unexpected response: {r:?}"),
        };

        // Set message (shared between rings)
        let evt = Event::TxSetMessage(heapless::Vec::from_slice(&params.message).unwrap());
        let r = engine.update(&evt).expect("Set message");

        assert_eq!(
            r.digest(),
            Some(digest.update(&evt.hash().unwrap())),
            "TX digest mismatch"
        );
        assert_eq!(r.state(), Some(State::Pending));

        // Approve transaction
        engine.approve(&digest);

        // Start ring signing
        let evt = Event::TxRingInit {
            ring_size: RING_SIZE as u8,
            value: params.value,
            token_id: params.token_id,
            real_index: params.real_index as u8,
            subaddress_index: params.target_subaddress_index,
            onetime_private_key: None,
        };
        let r = engine.update(&evt).expect("Init ring");

        assert_eq!(
            r.digest(),
            Some(digest.update(&evt.hash().unwrap())),
            "TX digest mismatch"
        );

        // Set blindings
        engine
            .update(&Event::TxSetBlinding {
                blinding: params.blinding,
                output_blinding: pseudo_output_blinding,
            })
            .expect("Set blinding");

        // Load txouts into ring
        for n in 0..RING_SIZE {
            let i = (params.real_index + n) % RING_SIZE;
            let tx_out = &params.ring[i];

            assert_eq!(
                engine.state,
                State::SignRing(RingState::BuildRing(n as u8)),
                "add txout {} invalid state: {:?}",
                i,
                engine.state
            );

            let r = engine
                .update(&Event::TxAddTxout(i as u8, tx_out.clone()))
                .expect("Failed to add txout");

            if n < RING_SIZE - 1 {
                assert_eq!(
                    r,
                    State::SignRing(RingState::BuildRing(n as u8 + 1)),
                    "add txout {} failed (state: {:?})",
                    n,
                    engine.state
                );
            } else {
                assert_eq!(
                    r,
                    State::SignRing(RingState::Execute),
                    "add final txout {} failed (state: {:?})",
                    n,
                    engine.state
                );
            }
        }

        assert_eq!(engine.state, State::SignRing(RingState::Execute));

        // Generate signature
        let state = engine.update(&Event::TxSign).expect("Execute sign");

        // Check key image is valid
        let expected_key_image = KeyImage::from(&params.onetime_private_key);
        let (key_image, c_zero) = match state {
            Output::State {
                state: State::SignRing(RingState::Complete { key_image, c_zero }),
                ..
            } => {
                assert_eq!(key_image, expected_key_image);
                (key_image, c_zero)
            }
            _ => panic!("unexpected state: {state:?}"),
        };

        // Fetch responses
        let responses: Vec<CurveScalar, RESP_SIZE> = (0..RESP_SIZE)
            .map(|i| {
                let resp = engine
                    .update(&Event::TxGetResponse { index: i as u8 })
                    .expect("Fetch response");

                match resp {
                    Output::TxResponse {
                        ring_index: _,
                        scalar,
                    } => scalar.into(),
                    _ => panic!("Unexpected response: {resp:?}"),
                }
            })
            .collect();

        #[cfg(feature = "log")]
        {
            log::debug!("c_zero: {}", CurveScalar::from(c_zero));
            log::debug!("responses: {:#?}", responses);
            log::debug!("key_image: {:#?}", key_image);
        }

        // Recover spend and onetime key for receiver

        let target_subaddr = account.subaddress(params.target_subaddress_index);

        let real_txout = &params.ring[params.real_index];

        let subaddr_spend_key = recover_public_subaddress_spend_key(
            account.view_private_key().as_ref(),
            &RistrettoPublic::try_from(&real_txout.target_key).unwrap(),
            &RistrettoPublic::try_from(&real_txout.public_key).unwrap(),
        );

        let onetime_private_key = recover_onetime_private_key(
            &RistrettoPublic::try_from(&real_txout.public_key).unwrap(),
            account.view_private_key().as_ref(),
            target_subaddr.spend_private_key().as_ref(),
        );

        assert_eq!(
            &subaddr_spend_key,
            &target_subaddr.spend_public_key(),
            "Subaddress spend key recovery mismatch"
        );

        assert_eq!(
            RistrettoPublic::try_from(&real_txout.target_key).unwrap(),
            RistrettoPublic::from(&onetime_private_key),
            "Onetime private key recovery mismatch"
        );

        // Verify ring

        let output_commitment =
            CompressedCommitment::new(params.value, pseudo_output_blinding, &params.generator);

        let verifier = MlsagVerify {
            message: &params.message,
            c_zero: &CurveScalar::from(c_zero),
            responses: responses.as_slice(),
            key_image: &key_image,
            ring: params.ring.as_slice(),
            output_commitment: &output_commitment,
        };

        let mut recomputed_c = [Scalar::default(); RING_SIZE];
        verifier
            .verify(&mut recomputed_c[..])
            .expect("Failed to verify ring");
    }
}
