// Copyright (c) 2022-2023 The MobileCoin Foundation

use alloc::string::ToString;

use prost::{
    bytes::{BufMut, BytesMut},
    Message,
};

use mc_core::account::{RingCtAddress, ShortAddressHash};

use crate::engine::Error;

mod display;
pub use display::*;

mod schnorrkel;
pub use schnorrkel::sign_authority;

// Include generated protobuf types
include!(concat!(env!("OUT_DIR"), "/mob.rs"));

/// Helper to digest PublicAddress equivalents for [ShortAddressHash]
/// without requiring mc-account-keys (or alloc / bytes).
///
/// This is a re-implementation of the derived [Digestible] for PublicAddress, with tests to ensure these remain in-sync.
#[cfg_attr(feature = "noinline", inline(never))]
pub(crate) fn digest_public_address(
    subaddress: impl RingCtAddress,
    fog_report_url: &str,
    fog_authority_sig: &[u8],
) -> ShortAddressHash {
    use mc_crypto_digestible::{DigestTranscript, Digestible, MerlinTranscript};

    // Setup transcript
    let context = b"mc-address";
    let mut transcript = <MerlinTranscript as DigestTranscript>::new();

    // Write [PublicAddress] equivalent transcript
    transcript.append_agg_header(context, "PublicAddress".as_bytes());
    subaddress
        .view_public_key()
        .inner()
        .append_to_transcript_allow_omit("view_public_key".as_bytes(), &mut transcript);
    subaddress
        .spend_public_key()
        .inner()
        .append_to_transcript_allow_omit("spend_public_key".as_bytes(), &mut transcript);
    fog_report_url.append_to_transcript("fog_report_url".as_bytes(), &mut transcript);
    r#""#.append_to_transcript("fog_report_id".as_bytes(), &mut transcript);
    fog_authority_sig.append_to_transcript("fog_authority_sig".as_bytes(), &mut transcript);
    transcript.append_agg_closer(context, "PublicAddress".as_bytes());

    // Extract digest
    let mut digest = [0u8; 32];
    transcript.extract_digest(&mut digest);

    // Return first 16 bytes as ShortAddressHash
    let hash: [u8; 16] = digest[0..16].try_into().expect("arithmetic error");
    ShortAddressHash::from(hash)
}

/// Helper to b58 encode [PublicAddress] equivalent types without
/// pulling in no-std incompatible `mc_api` dependency.
#[cfg_attr(feature = "noinline", inline(never))]
pub fn b58_encode_public_address<const N: usize>(
    subaddress: impl RingCtAddress,
    fog_report_url: &str,
    fog_authority_sig: &[u8],
) -> Result<heapless::String<N>, Error> {
    use printable_wrapper::*;

    let view_public = subaddress.view_public_key();
    let spend_public = subaddress.spend_public_key();

    // Build printable protobuf wrapper
    // NOTE: this uses prost / is heavily alloc'd under the hood
    let p = PrintableWrapper {
        wrapper: Some(Wrapper::PublicAddress(PublicAddress {
            view_public_key: Some(CompressedRistretto {
                data: view_public.to_bytes().to_vec(),
            }),
            spend_public_key: Some(CompressedRistretto {
                data: spend_public.to_bytes().to_vec(),
            }),
            fog_report_url: fog_report_url.to_string(),
            fog_report_id: "".to_string(),
            fog_authority_sig: fog_authority_sig.to_vec(),
        })),
    };

    // Encode to temporary byte buffer
    // TODO: prefer not to use alloc here but, BufMut seems to be broken for
    // const generic types?!
    let mut data = BytesMut::with_capacity(p.encoded_len() + 4);
    // Pre-allocate space for checksum
    data.put_bytes(0, 4);
    // Encode proto to buffer, errors are returned rather than unwrapped
    // so the caller decides how to present these (MOB-2026-L1.12)
    p.encode(&mut data).map_err(|_| Error::EncodingFailed)?;

    // Force drop `p` to free up heap memory
    drop(p);

    // Compute checksum for encoded address
    let checksum = crc::Crc::<u32>::new(&crc::CRC_32_ISO_HDLC)
        .checksum(&data[4..])
        .to_le_bytes();

    // Write checksum to start of buffer
    data[0..4].copy_from_slice(&checksum);

    // Encode address to b58
    let mut buff = HeaplessEncodeTarget::<N>(heapless::String::new());
    // (fails if the address does not fit `N`, MOB-2026-L1.12)
    let _n = bs58::encode(&data)
        .into(&mut buff)
        .map_err(|_| Error::EncodingFailed)?;

    Ok(buff.0)
}

/// Helper to support bs58 encoding to [heapless::String] types
struct HeaplessEncodeTarget<const N: usize>(heapless::String<N>);

impl<const N: usize> bs58::encode::EncodeTarget for HeaplessEncodeTarget<N> {
    fn encode_with(
        &mut self,
        max_len: usize,
        f: impl for<'a> FnOnce(&'a mut [u8]) -> bs58::encode::Result<usize>,
    ) -> bs58::encode::Result<usize> {
        // Fetch vec and resize
        let v = unsafe { self.0.as_mut_vec() };
        v.resize_default(max_len)
            .map_err(|_| bs58::encode::Error::BufferTooSmall)?;

        // Encode into resized vec
        let n = match f(&mut v[..]) {
            Ok(n) => n,
            Err(e) => {
                // On encoding failure clear vec to avoid returning
                // invalid utf8 string
                v.clear();
                return Err(e);
            }
        };

        // Truncate down to encoded len
        v.truncate(n);

        Ok(n)
    }
}

#[cfg(test)]
mod test {
    use mc_account_keys::AccountKey;
    use mc_api::printable::printable_wrapper::Wrapper;

    use super::*;
    use crate::engine::{FogCert, FogId};

    const FOGS: &[FogId] = &[
        FogId::MobMain,
        FogId::MobTest,
        FogId::SignalMain,
        FogId::SignalTest,
    ];

    #[test]
    fn short_address_hash_no_fog() {
        for _i in 0..10 {
            // Create random account without fog info
            let a = AccountKey::random(&mut rand::rng());

            // Test short address hashing
            let h1 = ShortAddressHash::from(&a.default_subaddress());
            let h2 = digest_public_address(a.default_subaddress(), "", &[]);

            assert_eq!(h1, h2);
        }
    }

    #[test]
    fn short_address_hash_with_fog() {
        for f in FOGS {
            for _i in 0..10 {
                // Create random account with fog info
                let a = AccountKey::random(&mut rand::rng()).with_fog(f.url(), "", f.spki());
                let p = a.default_subaddress();

                // Test short address hashing
                let h1 = ShortAddressHash::from(&p);
                let h2 = digest_public_address(
                    &p,
                    p.fog_report_url().unwrap_or(""),
                    p.fog_authority_sig().unwrap_or(&[]),
                );

                assert_eq!(h1, h2);
            }
        }
    }

    const B58_MAX_LEN: usize = 512;

    /// An address that does not fit the output buffer is an error rather
    /// than a panic (MOB-2026-L1.12)
    #[test]
    fn b58_address_buffer_too_small() {
        let a = AccountKey::random(&mut rand::rng());
        let p = a.default_subaddress();

        let r = b58_encode_public_address::<8>(&p, "", &[]);
        assert_eq!(r, Err(Error::EncodingFailed));
    }

    #[test]
    fn b58_address_no_fog() {
        for _i in 0..10 {
            // Create random account without fog info
            let a = AccountKey::random(&mut rand::rng());
            let p = a.default_subaddress();

            // Local b58 encoding
            let s1 = b58_encode_public_address::<B58_MAX_LEN>(
                &p,
                p.fog_report_url().unwrap_or(""),
                p.fog_authority_sig().unwrap_or(&[]),
            )
            .unwrap();

            // API standard b58 encoding
            let wrapper = mc_api::printable::PrintableWrapper {
                wrapper: Some(Wrapper::PublicAddress(mc_api::external::PublicAddress {
                    view_public_key: Some(mc_api::external::CompressedRistretto {
                        data: p.view_public_key().to_bytes().to_vec(),
                    }),
                    spend_public_key: Some(mc_api::external::CompressedRistretto {
                        data: p.spend_public_key().to_bytes().to_vec(),
                    }),
                    ..Default::default()
                })),
            };
            let s2 = wrapper.b58_encode();

            assert_eq!(s1.as_str(), s2.as_str());
        }
    }

    #[test]
    fn b58_address_with_fog() {
        for f in FOGS {
            for _i in 0..10 {
                // Create random account with fog info
                let a = AccountKey::random(&mut rand::rng()).with_fog(f.url(), "", f.spki());
                let p = a.default_subaddress();

                // Local b58 encoding
                let s1 = b58_encode_public_address::<B58_MAX_LEN>(
                    &p,
                    p.fog_report_url().unwrap_or(""),
                    p.fog_authority_sig().unwrap_or(&[]),
                )
                .unwrap();

                // API standard b58 encoding
                let wrapper = mc_api::printable::PrintableWrapper {
                    wrapper: Some(Wrapper::PublicAddress(mc_api::external::PublicAddress {
                        view_public_key: Some(mc_api::external::CompressedRistretto {
                            data: p.view_public_key().to_bytes().to_vec(),
                        }),
                        spend_public_key: Some(mc_api::external::CompressedRistretto {
                            data: p.spend_public_key().to_bytes().to_vec(),
                        }),
                        fog_report_url: p.fog_report_url().unwrap_or("").to_string(),
                        fog_report_id: "".to_string(),
                        fog_authority_sig: p.fog_authority_sig().unwrap_or(&[]).to_vec(),
                    })),
                };
                let s2 = wrapper.b58_encode();

                assert_eq!(s1.as_str(), s2.as_str());
            }
        }
    }
}
