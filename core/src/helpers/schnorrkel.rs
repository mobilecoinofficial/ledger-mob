//! Schrnorrkel / fog authority signing helpers
//!
//! These implement the same behaviour as the upstream `Signer` and `Verifier`
//! traits, with modifications to reduce stack use for execution on the ledger.
//!

use core::convert::Infallible;

use mc_core::keys::SubaddressViewPrivate;
use mc_crypto_digestible::MerlinTranscript;
use mc_crypto_keys::{RistrettoPrivate, RistrettoSignature};

use rand_core::{
    block::{BlockRng, Generator},
    SeedableRng, TryCryptoRng, TryRng,
};
use rand_hc::Hc128Core;
use schnorrkel::{context::attach_rng, SecretKey as SchnorrkelPrivate};
use zeroize::{zeroize_flat_type, Zeroize, Zeroizing};

/// Pointer container for [Hc128Core], allowing this to be used with
/// [BlockRng] without a second copy of the (~4k) HC128 state on the stack.
///
/// The HC128 state and any buffered output are zeroized when the wrapping
/// [BlockRng] is dropped.
struct Hc128CoreRef<'a>(&'a mut Hc128Core);

impl Generator for Hc128CoreRef<'_> {
    type Output = <Hc128Core as Generator>::Output;

    #[inline]
    fn generate(&mut self, output: &mut Self::Output) {
        self.0.generate(output)
    }

    /// Called on drop of the [BlockRng] output buffer
    fn drop(&mut self, output: &mut Self::Output) {
        // Zeroize buffered RNG output
        output.zeroize();

        // Zeroize HC128 state, derived from the secret nonce
        // SAFETY: `Hc128Core` is a flat type (`[u32; 1024]` and a `usize`
        // counter, no pointers or drop glue) for which all-zero is valid
        unsafe { zeroize_flat_type(self.0 as *mut Hc128Core) }
    }
}

/// [Hc128Core] based RNG operating over a reference to the core state,
/// equivalent to [rand_hc::Hc128Rng]
struct Hc128RefRng<'a>(BlockRng<Hc128CoreRef<'a>>);

impl<'a> Hc128RefRng<'a> {
    fn new(core: &'a mut Hc128Core) -> Self {
        Self(BlockRng::new(Hc128CoreRef(core)))
    }
}

impl TryRng for Hc128RefRng<'_> {
    type Error = Infallible;

    #[inline]
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.0.next_word())
    }

    #[inline]
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        Ok(self.0.next_u64_from_u32())
    }

    #[inline]
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.fill_bytes(dest);
        Ok(())
    }
}

impl TryCryptoRng for Hc128RefRng<'_> {}

/// Initialise an [Hc128Core] from the provided seed.
///
/// [Hc128Core::from_seed] builds the (~4k) state in a temporary before moving
/// this into place. This must not be inlined so that temporary lives in this
/// (short lived) frame rather than the caller's, which stays allocated through
/// the stack-heavy signing operation.
///
/// NOTE: the temporary is created within `from_seed` so cannot be zeroized
/// here, and binding or writing the result via a local or out-pointer adds a
/// further copy to this frame.
#[inline(never)]
fn hc128_init(seed: &[u8; 32]) -> Hc128Core {
    Hc128Core::from_seed(*seed)
}

// Create a deterministic nonce using a merlin transcript. See this crate's
// README for a security statement.
// The nonce is written to the provided buffer so the caller holds the only
// copy (and is responsible for zeroizing this).
#[inline(never)]
fn schnorrkel_nonce(
    private_key: &RistrettoPrivate,
    context: &[u8],
    message: &[u8],
    nonce: &mut [u8; 32],
) {
    let mut transcript = MerlinTranscript::new(b"SigningNonce");
    transcript.append_message(b"context", context);
    transcript.append_message(b"private", private_key.as_ref());
    transcript.append_message(b"message", message);
    transcript.challenge_bytes(b"nonce", nonce);
}

// Construct a Schnorrkel SecretKey object from ourselves, and our nonce value
#[inline(never)]
fn schnorrkel_secret(private_key: &RistrettoPrivate, nonce: &[u8; 32]) -> SchnorrkelPrivate {
    // Zeroized on drop as this contains the private key and nonce
    let mut secret_bytes = Zeroizing::new([0u8; 64]);
    secret_bytes[0..32].copy_from_slice(private_key.as_ref());
    secret_bytes[32..64].copy_from_slice(&nonce[..]);
    SchnorrkelPrivate::from_bytes(&secret_bytes[..]).unwrap()
}

#[inline(never)]
fn schnorrkel_sign(
    private_key: &RistrettoPrivate,
    context: &[u8],
    message: &[u8],
) -> RistrettoSignature {
    // Create a deterministic nonce using a merlin transcript. See this crate's
    // README for a security statement.
    // (zeroized on drop)
    let mut nonce = Zeroizing::new([0u8; 32]);
    schnorrkel_nonce(private_key, context, message, &mut nonce);

    // Construct a Schnorrkel SecretKey object from ourselves, and our nonce value
    // NOTE: this is used in place rather than converted to a `Keypair`, as
    // moving the key would leave a copy that is not zeroized on drop
    let secret_key = schnorrkel_secret(private_key, &nonce);
    let public_key = secret_key.to_public();

    // SigningContext provides domain separation for signature
    let t = schnorrkel::signing_context(context).bytes(message);
    // NOTE: This signature is deterministic due to using the above nonce as the rng
    // seed

    // Setup HC128 RNG core, initialised out of line so only one copy of the
    // state is held in this frame
    let mut core = hc128_init(&nonce);

    // Wrap this in a BlockRng using a pointer container to avoid further
    // stack allocation, the core and output are zeroized when this is dropped
    let mut csprng = Hc128RefRng::new(&mut core);

    let mut transcript = attach_rng(t, &mut csprng);
    RistrettoSignature::from(secret_key.sign(&mut transcript, &public_key))
}

/// Canonical signing context byte string
const CONTEXT: &[u8] = b"Fog authority signature";

/// Re-implementation of `Signer` for `RistrettoPrivate` using reference types
/// to minimize stack allocations
#[inline(never)]
pub fn sign_authority(
    private_key: &SubaddressViewPrivate,
    spki_bytes: &[u8],
) -> RistrettoSignature {
    schnorrkel_sign(private_key.as_ref(), CONTEXT, spki_bytes)
}

#[cfg(test)]
mod test {
    use mc_account_keys::{AccountKey, DEFAULT_SUBADDRESS_INDEX};
    use mc_crypto_keys::RistrettoPublic;
    use mc_fog_sig_authority::{Signer, Verifier};
    use mc_util_from_random::FromRandom;

    use ledger_mob_apdu::tx::FogId;

    use super::*;
    use crate::engine::FogCert;

    const FOGS: &[FogId] = &[
        FogId::MobMain,
        FogId::MobTest,
        FogId::SignalMain,
        FogId::SignalTest,
    ];

    #[test]
    fn schnorrkel_sign_verify() {
        for _i in 0..10 {
            let k = RistrettoPrivate::from_random(&mut rand::rng());
            let p = RistrettoPublic::from(&k);
            let spki = FogId::MobMain.spki();

            // Generate using upstream impl
            let s1 = k.sign_authority(spki).unwrap();
            p.verify_authority(spki, &s1).unwrap();

            // Generate using local impl
            let s2 = sign_authority(&k.into(), spki);
            p.verify_authority(spki, &s2).unwrap();

            // Check impls match
            assert_eq!(s1, s2);
        }
    }

    #[test]
    fn fog_authority_sigs() {
        for f in FOGS {
            for _i in 0..10 {
                // Create random account with fog info
                let spki = f.spki();
                let a = AccountKey::random(&mut rand::rng()).with_fog(f.url(), "", spki);

                // Using the default subaddress
                let subaddr = a.subaddress(DEFAULT_SUBADDRESS_INDEX);
                let view_private = a.default_subaddress_view_private();

                // Generate authority signature using local impl
                let sig: [u8; 64] = sign_authority(&view_private.into(), spki).into();

                // Verify authority signature
                subaddr
                    .view_public_key()
                    .verify_authority(spki, &RistrettoSignature::try_from(&sig[..]).unwrap())
                    .unwrap();

                // Check local impl matches upstream
                assert_eq!(
                    sig,
                    subaddr.fog_authority_sig().unwrap(),
                    "Fog authority signature mismatch"
                );
            }
        }
    }
}
