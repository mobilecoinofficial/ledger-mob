// Copyright (c) 2022-2023 The MobileCoin Foundation

use core::mem::MaybeUninit;

use mc_core::{
    account::PublicSubaddress,
    keys::{RootViewPrivate, SubaddressSpendPrivate},
};
use mc_transaction_types::BlockVersion;

use ledger_mob_apdu::tx::TxOnetimeKey;

use super::Error;

#[cfg(feature = "mlsag")]
use super::ring::RingSigner;

#[cfg(feature = "summary")]
use super::{summary::Summarizer, MAX_RECORDS};

#[cfg(feature = "ident")]
use super::ident::Ident;

pub struct Function {
    inner: FunctionType,
}

impl Default for Function {
    fn default() -> Self {
        Self {
            inner: FunctionType::None,
        }
    }
}

/// Enum for internal state machines to allow stack to be shared between functions
/// and encapsulate [out-pointer](https://doc.rust-lang.org/core/mem/union.MaybeUninit.html#out-pointers) usage to mitigate stack issues
#[allow(clippy::large_enum_variant)]
#[derive(Default)]
enum FunctionType {
    #[default]
    None,

    #[cfg(feature = "summary")]
    Summarize(MaybeUninit<Summarizer<MAX_RECORDS>>),

    #[cfg(feature = "mlsag")]
    RingSign(MaybeUninit<RingSigner>),

    #[cfg(feature = "ident")]
    Ident(Ident),
}

impl Function {
    /// Create a new / empty function context
    pub const fn new() -> Self {
        Self {
            inner: FunctionType::None,
        }
    }

    /// Setup ring-signer context
    ///
    /// this uses out-pointer based init to avoid stack allocation
    /// see: <https://doc.rust-lang.org/core/mem/union.MaybeUninit.html#out-pointers>
    ///
    /// On error the context is left empty (no function) and nothing is
    /// dropped, `RingSigner::init` must not write to the out-pointer when
    /// returning `Err`.
    #[cfg(feature = "mlsag")]
    #[allow(clippy::too_many_arguments)]
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn ring_signer_init(
        &mut self,
        ring_size: usize,
        real_index: usize,
        root_view_private: &RootViewPrivate,
        subaddress_spend_private: &SubaddressSpendPrivate,
        value: u64,
        message: &[u8],
        token_id: u64,
        onetime_private_key: Option<TxOnetimeKey>,
    ) -> Result<&mut RingSigner, Error> {
        // Clear function prior to init (executes drop)
        self.clear();

        // Setup uninitialised context
        self.inner = FunctionType::RingSign(MaybeUninit::uninit());

        // Return uninitialised context pointer
        let p = match &mut self.inner {
            FunctionType::RingSign(s) => s.as_mut_ptr(),
            _ => unreachable!(),
        };

        // Initialise ring signer
        if let Err(e) = unsafe {
            RingSigner::init(
                p,
                ring_size,
                real_index,
                root_view_private,
                subaddress_spend_private,
                value,
                message,
                token_id,
                onetime_private_key,
            )
        } {
            // Reset context and return error
            // NOTE: `init` failed so the slot is uninitialised, this must
            // _not_ call `clear()` as that would drop the stale contents
            self.inner = FunctionType::None;

            return Err(e);
        }

        // Return initialised ring signer
        Ok(unsafe { &mut *p })
    }

    /// Fetch ring signer context
    #[cfg(feature = "mlsag")]
    pub fn ring_signer(&mut self) -> Option<&mut RingSigner> {
        match &mut self.inner {
            FunctionType::RingSign(s) => Some(unsafe { &mut *s.as_mut_ptr() }),
            _ => None,
        }
    }

    /// Fetch ring signer context
    #[cfg(feature = "mlsag")]
    pub fn ring_signer_ref(&self) -> Option<&RingSigner> {
        match &self.inner {
            FunctionType::RingSign(s) => Some(unsafe { &*s.as_ptr() }),
            _ => None,
        }
    }

    /// Setup summarizer context
    ///
    /// this uses out-pointer based init to avoid stack allocation
    /// see: <https://doc.rust-lang.org/core/mem/union.MaybeUninit.html#out-pointers>
    ///
    /// On error the context is left empty (no function) and nothing is
    /// dropped, `Summarizer::init` must not write to the out-pointer when
    /// returning `Err`.
    #[cfg(feature = "summary")]
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn summarizer_init(
        &mut self,
        message: &[u8; 32],
        block_version: BlockVersion,
        num_outputs: usize,
        num_inputs: usize,
        view_private_key: &RootViewPrivate,
        change_subaddress: &PublicSubaddress,
    ) -> Result<&mut Summarizer<MAX_RECORDS>, Error> {
        // Clear function prior to init (executes drop)

        self.clear();

        // Setup uninitialised context
        self.inner = FunctionType::Summarize(MaybeUninit::uninit());

        // Return uninitialised context pointer
        let p = match &mut self.inner {
            FunctionType::Summarize(s) => s.as_mut_ptr(),
            _ => unreachable!(),
        };

        // Initialise summarizer memory
        if let Err(e) = unsafe {
            Summarizer::init(
                p,
                message,
                block_version,
                num_outputs,
                num_inputs,
                view_private_key,
                change_subaddress,
            )
        } {
            // Reset context and return error
            // NOTE: `init` failed so the slot is uninitialised, this must
            // _not_ call `clear()` as that would drop the stale contents
            self.inner = FunctionType::None;

            return Err(e);
        }

        // Return summarizer context
        Ok(unsafe { &mut *p })
    }

    /// Fetch summarizer context
    #[cfg(feature = "summary")]
    pub fn summarizer(&mut self) -> Option<&mut Summarizer<MAX_RECORDS>> {
        match &mut self.inner {
            FunctionType::Summarize(s) => Some(unsafe { &mut *s.as_mut_ptr() }),
            _ => None,
        }
    }

    /// Fetch summarizer context
    #[cfg(feature = "summary")]
    pub fn summarizer_ref(&self) -> Option<&Summarizer<MAX_RECORDS>> {
        match &self.inner {
            FunctionType::Summarize(s) => Some(unsafe { &*s.as_ptr() }),
            _ => None,
        }
    }

    /// Initialise identity function
    #[cfg(feature = "ident")]
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn ident_init(
        &mut self,
        identity_index: u32,
        uri: &str,
        challenge: &[u8],
    ) -> Result<&mut Ident, Error> {
        // Clear function prior to init (executes drop)
        self.clear();

        // Setup ident context
        self.inner = FunctionType::Ident(Ident::new(identity_index, uri, challenge)?);

        // Return ident context
        match &mut self.inner {
            FunctionType::Ident(s) => Ok(s),
            _ => unreachable!(),
        }
    }

    /// Fetch ident context
    #[cfg(feature = "ident")]
    pub fn ident_ref(&self) -> Option<&Ident> {
        match &self.inner {
            FunctionType::Ident(s) => Some(s),
            _ => None,
        }
    }

    /// Clear context, executing drop if required
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn clear(&mut self) {
        match &mut self.inner {
            #[cfg(feature = "mlsag")]
            FunctionType::RingSign(s) => unsafe {
                s.assume_init_drop();
            },
            #[cfg(feature = "summary")]
            FunctionType::Summarize(s) => unsafe { s.assume_init_drop() },
            _ => (),
        }

        self.inner = FunctionType::None;
    }
}

#[cfg(test)]
mod test {
    use mc_core::account::{Account, PublicSubaddress};
    use mc_crypto_keys::{RistrettoPrivate, RistrettoPublic};
    use mc_transaction_types::BlockVersion;
    use mc_util_from_random::FromRandom;
    use rand::random;

    use super::super::ring::RING_SIZE;
    use super::{Error, Function};

    // Set function container to ident mode
    fn ident_init(f: &mut Function) {
        f.ident_init(0, "test.lol", &random::<[u8; 32]>()).unwrap();
    }

    // Attempt to set function container to summary generator mode
    fn summary_init_with(
        f: &mut Function,
        num_outputs: usize,
        num_inputs: usize,
    ) -> Result<(), Error> {
        let account = Account::new(
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
        );

        let change_view_private = RistrettoPrivate::from_random(&mut rand::rng());
        let change_spend_private = RistrettoPrivate::from_random(&mut rand::rng());
        let change = PublicSubaddress {
            view_public: RistrettoPublic::from(&change_view_private).into(),
            spend_public: RistrettoPublic::from(&change_spend_private).into(),
        };

        f.summarizer_init(
            &[0u8; 32],
            BlockVersion::THREE,
            num_outputs,
            num_inputs,
            account.view_private_key(),
            &change,
        )
        .map(|_| ())
    }

    // Set function container to summary generator mode
    fn summary_init(f: &mut Function) {
        summary_init_with(f, 3, 2).unwrap();
    }

    // Attempt to set function container to ring signing mode
    fn ring_init_with(
        f: &mut Function,
        ring_size: usize,
        real_index: usize,
        message: &[u8],
    ) -> Result<(), Error> {
        let account = Account::new(
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
        );

        let change_spend_private = RistrettoPrivate::from_random(&mut rand::rng());

        let onetime_private_key = RistrettoPrivate::from_random(&mut rand::rng());

        f.ring_signer_init(
            ring_size,
            real_index,
            account.view_private_key(),
            &change_spend_private.into(),
            random(),
            message,
            2,
            Some(onetime_private_key.into()),
        )
        .map(|_| ())
    }

    // Set function container to ring signing mode
    fn ring_init(f: &mut Function) {
        ring_init_with(f, 11, 3, &random::<[u8; 32]>()).unwrap();
    }

    // Attempt summarizer init with invalid arguments (no inputs)
    fn summary_init_fail(f: &mut Function) {
        let account = Account::new(
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
        );

        let change_view_private = RistrettoPrivate::from_random(&mut rand::rng());
        let change_spend_private = RistrettoPrivate::from_random(&mut rand::rng());
        let change = PublicSubaddress {
            view_public: RistrettoPublic::from(&change_view_private).into(),
            spend_public: RistrettoPublic::from(&change_spend_private).into(),
        };

        assert!(f
            .summarizer_init(
                &[0u8; 32],
                BlockVersion::THREE,
                1,
                0,
                account.view_private_key(),
                &change,
            )
            .is_err());
    }

    // Attempt ring signer init with invalid arguments (oversized ring)
    fn ring_init_fail(f: &mut Function) {
        let account = Account::new(
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
            RistrettoPrivate::from_random(&mut rand::rng()).into(),
        );

        let change_spend_private = RistrettoPrivate::from_random(&mut rand::rng());

        assert!(f
            .ring_signer_init(
                12,
                3,
                account.view_private_key(),
                &change_spend_private.into(),
                random(),
                &random::<[u8; 32]>(),
                2,
                None,
            )
            .is_err());
    }

    fn clear(f: &mut Function) {
        f.clear();
    }

    /// Miri test for function init / state changes
    #[test]
    fn miri_function_states() {
        let mut f = Function::new();

        // Collect state transition functions, including failed inits which
        // must leave the function empty without dropping an uninitialised slot
        let states = &[
            ident_init,
            summary_init,
            ring_init,
            summary_init_fail,
            ring_init_fail,
            clear,
        ];

        // Iterate through possible state transitions
        for i in 0..states.len() {
            for j in 0..states.len() {
                // Call first state
                states[i](&mut f);
                // Call next state
                states[j](&mut f);
            }
        }
    }

    /// Miri test for failed summarizer init (MOB-2026-M5), the failed init
    /// must leave the container empty and must not drop uninitialised memory
    #[test]
    fn miri_function_summary_init_fail() {
        // (num_outputs, num_inputs), rejected by `Summarizer::init`
        for (num_outputs, num_inputs) in [(3, 0), (0, 2), (0, 0)] {
            let mut f = Function::new();

            // Failure from an empty container
            assert_eq!(
                summary_init_with(&mut f, num_outputs, num_inputs),
                Err(Error::SummaryInitFailed)
            );
            assert!(f.summarizer_ref().is_none());

            // Clear then re-init
            f.clear();
            summary_init(&mut f);
            assert!(f.summarizer_ref().is_some());

            // Failure over a live context (previous context must be dropped)
            assert_eq!(
                summary_init_with(&mut f, num_outputs, num_inputs),
                Err(Error::SummaryInitFailed)
            );
            assert!(f.summarizer_ref().is_none());

            // Re-init without an explicit clear, then clear again
            summary_init(&mut f);
            assert!(f.summarizer_ref().is_some());
            f.clear();
            assert!(f.summarizer_ref().is_none());
        }
    }

    /// Miri test for failed ring signer init (MOB-2026-M5), the failed init
    /// must leave the container empty and must not drop uninitialised memory
    #[test]
    fn miri_function_ring_init_fail() {
        let message = [0u8; 32];
        let long_message = [0u8; 67];

        // (ring_size, real_index, message), rejected by `RingSigner::init`
        let cases: &[(usize, usize, &[u8])] = &[
            // ring_size > RING_SIZE
            (RING_SIZE + 1, 3, &message),
            // real_index > RING_SIZE
            (RING_SIZE, RING_SIZE + 1, &message),
            // real_index > ring_size
            (5, 6, &message),
            // ring_size == 0 (MOB-2026-L1.5)
            (0, 0, &message),
            // real_index == ring_size (MOB-2026-L1.5)
            (5, 5, &message),
            (RING_SIZE, RING_SIZE, &message),
            // message > MESSAGE_MAX
            (RING_SIZE, 3, &long_message),
        ];

        for (ring_size, real_index, message) in cases {
            let mut f = Function::new();

            // Failure from an empty container
            assert_eq!(
                ring_init_with(&mut f, *ring_size, *real_index, message),
                Err(Error::RingInitFailed)
            );
            assert!(f.ring_signer_ref().is_none());

            // Clear then re-init
            f.clear();
            ring_init(&mut f);
            assert!(f.ring_signer_ref().is_some());

            // Failure over a live context (previous context must be dropped)
            assert_eq!(
                ring_init_with(&mut f, *ring_size, *real_index, message),
                Err(Error::RingInitFailed)
            );
            assert!(f.ring_signer_ref().is_none());

            // Re-init without an explicit clear, then clear again
            ring_init(&mut f);
            assert!(f.ring_signer_ref().is_some());
            f.clear();
            assert!(f.ring_signer_ref().is_none());
        }
    }
}
