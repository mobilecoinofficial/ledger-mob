// Copyright (c) 2022-2023 The MobileCoin Foundation

use encdec::{Decode, Encode};
use ledger_proto::ApduStatic;

use mc_core::keys::Key;
use mc_crypto_keys::{RistrettoPrivate, RistrettoPublic};

use crate::{helpers::*, ApduError, Instruction, MOB_APDU_CLA};

/// Marker trait for onetime key type (to be moved to `mc_core_types`)
#[derive(Copy, Clone, PartialEq, Default, Debug)]
pub struct TxOnetime;

/// Transaction onetime key type (to be moved to `mc_core_types`)
pub type TxOnetimeKey = Key<TxOnetime, TxOnetime, RistrettoPrivate>;

/// Marker trait for transaction key type (to be moved to `mc_core_types`)
#[derive(Copy, Clone, PartialEq, Default, Debug)]
pub struct Tx;

/// Transaction public key type (to be moved to `mc_core_types`)
pub type TxPublicKey = Key<Tx, Tx, RistrettoPublic>;

/// Transaction private key type (to be moved to `mc_core_types`)
pub type TxPrivateKey = Key<Tx, Tx, RistrettoPrivate>;

/// Transaction initialisation APDU, sets up a transaction for execution
///
/// ## Encoding:
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |   NUM_RINGS   |                    RESERVED                   |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                        ACCOUNT_INDEX                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                           TOKEN_ID                            |
/// |                        (u64, 8-byte)                          |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
///
#[derive(Clone, Debug, PartialEq, Encode, Decode)]
#[encdec(error = "ApduError")]
pub struct TxInit {
    /// Number of rings to be signed
    pub num_rings: u8,

    /// Reserved for future use (maintains 32-bit field alignment)
    #[encdec(with = "arr")]
    reserved: [u8; 3],

    /// Account index for SLIP-010 derivation
    pub account_index: u32,
}

impl ApduStatic for TxInit {
    const CLA: u8 = MOB_APDU_CLA;
    const INS: u8 = Instruction::TxInit as u8;
}

impl TxInit {
    /// Create a new [`TxInit`] request
    pub fn new(account_index: u32, num_rings: u8) -> Self {
        Self {
            num_rings,
            reserved: [0u8; 3],
            account_index,
        }
    }
}

/// Maximum [TxSetMessage] message length in bytes
///
/// Enforced by [TxSetMessage] encoding and decoding so that the
/// engine's fixed-size buffer can never overflow (the engine further
/// requires exactly 32 bytes).
pub const TX_MESSAGE_MAX_LEN: usize = 64;

/// Set the message for the transaction (blind signing)
///
/// Bypasses transaction summary verification, the app rejects this request
/// unless blind signing has been enabled by the user in the device settings
/// (see `AppFlags::BLIND_SIGNING`). The message must be exactly 32 bytes.
///
/// ## Encoding:
/// ```text
///  0                   1                   2                   3
///  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |  MESSAGE_LEN  |                    RESERVED                   |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// |                                                               |
/// /                            MESSAGE                            /
/// /                       (variable length)                       /
/// |                                                               |
/// +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
/// ```
#[derive(Clone, PartialEq, Debug)]
pub struct TxSetMessage<'a> {
    /// `Message` for transaction, derived from prefix
    pub message: &'a [u8],
}

impl<'a> ApduStatic for TxSetMessage<'a> {
    const CLA: u8 = MOB_APDU_CLA;
    const INS: u8 = Instruction::TxSetMessage as u8;
}

impl<'a> TxSetMessage<'a> {
    pub fn new(message: &'a [u8]) -> Self {
        Self { message }
    }

    /// Compute hash of [TxSetMessage] object
    pub fn hash(&self) -> [u8; 32] {
        crate::digest::digest_tx_set_message(self.message)
    }
}

impl<'a> Encode for TxSetMessage<'a> {
    type Error = ApduError;

    /// Encode an [`TxSetMessage`] APDU into the provided buffer
    #[inline]
    fn encode(&self, buff: &mut [u8]) -> Result<usize, ApduError> {
        let d = self.message;

        if d.len() > TX_MESSAGE_MAX_LEN || buff.len() < d.len() + 4 {
            return Err(ApduError::InvalidLength);
        }

        let mut index = 0;
        buff[index] = d.len() as u8;
        buff[index + 1..index + 4].fill(0);
        index += 4;

        buff[index..][..d.len()].copy_from_slice(d);
        index += d.len();

        Ok(index)
    }

    #[inline]
    fn encode_len(&self) -> Result<usize, ApduError> {
        Ok(4 + self.message.len())
    }
}

impl<'a> Decode<'a> for TxSetMessage<'a> {
    type Output = Self;
    type Error = ApduError;

    /// Decode a [`TxSetMessage`] APDU from the provided buffer
    #[inline]
    fn decode(buff: &'a [u8]) -> Result<(Self, usize), ApduError> {
        let mut index = 0;

        // Check header length (MOB-06.8)
        if buff.len() < 4 {
            return Err(ApduError::InvalidLength);
        }

        let l = buff[index] as usize;
        index += 4;

        // Check message length is within protocol bounds (the engine stores
        // this in a fixed-size buffer) and the full buffer is present
        // (MOB-06.8, MOB-2026-L1.7 fixed by MOB-2026-M6.2)
        if l > TX_MESSAGE_MAX_LEN || buff.len() < index + l {
            return Err(ApduError::InvalidLength);
        }

        let message = &buff[index..][..l];
        index += l;

        Ok((Self { message }, index))
    }
}

#[cfg(test)]
mod test {
    use rand::random;

    use encdec::{Decode, Encode};

    use super::{TxInit, TxSetMessage, TX_MESSAGE_MAX_LEN};
    use crate::{test::encode_decode_apdu, ApduError};

    #[test]
    fn encode_decode_txinit() {
        let apdu = TxInit::new(random(), random());

        let mut buff = [0u8; 256];
        let _n = encode_decode_apdu(&mut buff, &apdu);

        //assert_eq!(n, 48);
    }

    #[test]
    fn encode_decode_tx_set_message() {
        let message: [u8; 32] = random();
        let apdu = TxSetMessage::new(&message);

        let mut buff = [0u8; 256];
        let n = encode_decode_apdu(&mut buff, &apdu);
        assert_eq!(n, 4 + 32);
    }

    #[test]
    fn tx_set_message_lengths() {
        let mut buff = [0u8; 256];

        // Short header is rejected
        assert!(matches!(
            TxSetMessage::decode(&buff[..3]),
            Err(ApduError::InvalidLength)
        ));

        // Truncated body is rejected
        buff[0] = 32;
        assert!(matches!(
            TxSetMessage::decode(&buff[..4 + 31]),
            Err(ApduError::InvalidLength)
        ));

        // Maximum length decodes
        buff[0] = TX_MESSAGE_MAX_LEN as u8;
        let (m, n) = TxSetMessage::decode(&buff).expect("max length decode failed");
        assert_eq!(n, 4 + TX_MESSAGE_MAX_LEN);
        assert_eq!(m.message.len(), TX_MESSAGE_MAX_LEN);

        // Over-long message is rejected on decode and encode
        buff[0] = (TX_MESSAGE_MAX_LEN + 1) as u8;
        assert!(matches!(
            TxSetMessage::decode(&buff),
            Err(ApduError::InvalidLength)
        ));

        let apdu = TxSetMessage::new(&[0xaa; TX_MESSAGE_MAX_LEN + 1]);
        assert!(matches!(
            apdu.encode(&mut buff),
            Err(ApduError::InvalidLength)
        ));
    }
}
