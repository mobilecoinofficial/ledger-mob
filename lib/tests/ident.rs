use std::time::Duration;

use encdec::{Decode, Encode};
use ledger_lib::Device;
use ledger_mob_apdu::{
    ident::{IdentSignReq, IDENT_MAX_URI_LEN},
    tx::TxInfo,
    ApduError, ApduStatic, MOB_APDU_CLA,
};
use ledger_mob_tests::ident::VECTORS;
use ledger_sim::*;

mod helpers;
use helpers::{approve_wallet_sync, setup};

/// Raw identity signing request with an arbitrary URI length, bypassing the
/// host-side bounds check in [IdentSignReq]'s encoder
#[derive(Clone, Debug, PartialEq)]
struct RawIdentSignReq {
    uri_len: usize,
}

impl ApduStatic for RawIdentSignReq {
    const CLA: u8 = MOB_APDU_CLA;
    const INS: u8 = IdentSignReq::INS;
}

impl Encode for RawIdentSignReq {
    type Error = ApduError;

    fn encode(&self, buff: &mut [u8]) -> Result<usize, ApduError> {
        let n = 8 + self.uri_len + 32;
        if buff.len() < n {
            return Err(ApduError::InvalidLength);
        }
        buff[..4].copy_from_slice(&0u32.to_le_bytes());
        buff[4] = self.uri_len as u8;
        buff[5] = 32;
        buff[6] = 0;
        buff[7] = 0;
        buff[8..][..self.uri_len].fill(b'a');
        buff[8 + self.uri_len..][..32].fill(0xaa);
        Ok(n)
    }

    fn encode_len(&self) -> Result<usize, ApduError> {
        Ok(8 + self.uri_len + 32)
    }
}

impl<'a> Decode<'a> for RawIdentSignReq {
    type Output = Self;
    type Error = ApduError;

    fn decode(_buff: &'a [u8]) -> Result<(Self, usize), ApduError> {
        Err(ApduError::InvalidEncoding)
    }
}

/// An identity request with a URI longer than the engine buffer (but within
/// the APDU payload) must be rejected with an error status, and the device
/// must remain usable afterwards (rather than aborting)
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "ident"), ignore = "requires ident feature to run")]
async fn mob_ident_long_uri_rejected() -> anyhow::Result<()> {
    let v = &VECTORS[0];
    let (d, s, mut t) = setup(Some(format!("hex:{}", hex::encode(v.seed())))).await;

    let mut buff = [0u8; 256];

    // Over-long URI is rejected
    let req = RawIdentSignReq {
        uri_len: IDENT_MAX_URI_LEN + 36,
    };
    let r = t
        .request::<TxInfo>(req, &mut buff, Duration::from_secs(1))
        .await;
    assert!(r.is_err(), "expected over-long identity URI to be rejected");

    // Device is still responsive, a normal identity request succeeds
    ledger_mob_tests::ident::test(t, || approve_ident(&s), v)
        .await
        .expect("Test run failed");

    // Exit simulator
    d.exit(s).await.expect("Target exit failed");

    Ok(())
}

/// Status word for `ledger_mob_core::engine::Error::InvalidText`
const INVALID_TEXT_STATUS: (u8, u8) = (0x6d, 0x12);

/// An identity request with a URI the device can not show unambiguously
/// must be refused with a status that says why (rather than a generic
/// error), and the device must remain usable afterwards
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "ident"), ignore = "requires ident feature to run")]
async fn mob_ident_invalid_uri_rejected() -> anyhow::Result<()> {
    let v = &VECTORS[0];
    let (d, s, mut t) = setup(Some(format!("hex:{}", hex::encode(v.seed())))).await;

    let mut buff = [0u8; 256];
    let challenge = [0xaau8; 32];

    // Line break, trailing space, empty
    for uri in ["ssh://a\nb", "https://bank.com ", ""] {
        let req = IdentSignReq::new(v.index, uri, &challenge);
        let r = t
            .request::<TxInfo>(req, &mut buff, Duration::from_secs(1))
            .await;

        match r {
            Err(ledger_lib::Error::UnknownStatus(a, b)) => {
                assert_eq!((a, b), INVALID_TEXT_STATUS, "{uri:?}")
            }
            r => panic!("expected {uri:?} to be refused as invalid text, got: {r:?}"),
        }
    }

    // Device is still responsive, a normal identity request succeeds
    ledger_mob_tests::ident::test(t, || approve_ident(&s), v)
        .await
        .expect("Test run failed");

    // Exit simulator
    d.exit(s).await.expect("Target exit failed");

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "ident"), ignore = "requires ident feature to run")]
async fn mob_ident() -> anyhow::Result<()> {
    for v in VECTORS {
        // Setup simulator with provided seed
        let seed = v.seed();
        let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

        ledger_mob_tests::ident::test(t, || approve_ident(&s), v)
            .await
            .expect("Test run failed");

        // Exit simulator
        d.exit(s).await.expect("Target exit failed");
    }

    Ok(())
}

/// Identity requests must succeed following an abandoned memo signing session
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "ident"), ignore = "requires ident feature to run")]
async fn mob_ident_after_memo_signer() -> anyhow::Result<()> {
    let v = &VECTORS[0];

    // Setup simulator with provided seed
    let seed = v.seed();
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    ledger_mob_tests::ident::after_memo_signer(
        t,
        || approve_wallet_sync(&s),
        || approve_ident(&s),
        v,
    )
    .await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Run transaction approval UI where required for tests
// TODO: this will change with TxSummary support
#[allow(unused)]
pub async fn approve_ident(h: &GenericHandle) {
    log::debug!("UI: Approve ident");

    let buttons = &[
        // Right button to move to URI screen
        Button::Right,
        // Right button to move to challenge screen (page 1/2, 32 byte challenge)
        Button::Right,
        // Right button to move to challenge page 2/2
        Button::Right,
        // Right button to move to allow screen
        Button::Right,
        // Both buttons to approve ident
        Button::Both,
    ];

    for b in buttons {
        // Press button
        h.button(*b, Action::PressAndRelease).await.unwrap();
        // Wait a moment for emulator to catch up
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
