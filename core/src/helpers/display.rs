// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Value formatting for display (MOB-2026-M6)
//!
//! Values are formatted in full, as a number (the sign and _every_ digit of
//! the value) and a token name. Nothing is truncated or abbreviated here.
//!
//! This knows nothing about the display these are shown on. Laying a value
//! out, and refusing one that does not fit, is up to the UI.

use core::{ops::Deref, str::from_utf8};

use emstr::EncodeStr;

use crate::engine::{Error, TokenId};

/// Buffer length that fits any formatted value.
///
/// The longest number is a sign, the 39 digits of an `i128` and a decimal
/// point, the longest token name a bracketed `u64` token id.
pub const TOKEN_VAL_MAX_LEN: usize = 64;

/// Check text is printable ASCII (`0x20..=0x7e`)
pub fn is_displayable_text(s: &str) -> bool {
    s.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

/// Check a URI can be shown unambiguously: non-empty, visible ASCII
/// (`0x21..=0x7e`).
///
/// Spaces are refused as well as anything [is_displayable_text] refuses, one
/// at the start or end of a (centred) line can not be seen, and a URI is
/// never valid with one. An empty URI would show as a blank page.
pub fn is_displayable_uri(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| (0x21..=0x7e).contains(&b))
}

/// Per-token information
struct TokenInfo {
    pub id: u64,
    /// Units per whole token, must be a power of ten
    pub scalar: i64,
}

/// Token information for rendering / display
const TOKENS: &[TokenInfo] = &[
    TokenInfo {
        id: 0,
        scalar: SCALAR_MOB,
    },
    TokenInfo {
        id: 1,
        scalar: 1_000_000,
    },
];

const SCALAR_MOB: i64 = 1_000_000_000_000;

/// Maximum decimal places supported by [TokenInfo::scalar] (`i64`)
const MAX_PLACES: usize = 19;

fn get_token_info(token_id: TokenId) -> Option<&'static TokenInfo> {
    TOKENS.iter().find(|&t| t.id == *token_id.deref())
}

/// Count decimal digits in an unsigned value
fn digits(mut v: u128) -> usize {
    let mut n = 1;
    while v >= 10 {
        v /= 10;
        n += 1;
    }
    n
}

/// Format a signed value (totals) and token type for display.
///
/// Returns the number and the token name as separate strings, for the caller
/// to lay out. The number is always complete, [Error::EncodingFailed] is
/// returned if `buff` is too short to hold this (see [TOKEN_VAL_MAX_LEN]).
pub fn fmt_token_val(
    value: i128,
    token_id: TokenId,
    buff: &mut [u8],
) -> Result<(&str, &str), Error> {
    fmt_amount(value < 0, value.unsigned_abs(), token_id, buff)
}

/// Format an unsigned value (outputs, fees) and token type for display,
/// see [fmt_token_val]
pub fn fmt_token_val_unsigned(
    value: u128,
    token_id: TokenId,
    buff: &mut [u8],
) -> Result<(&str, &str), Error> {
    fmt_amount(false, value, token_id, buff)
}

/// Shared formatter, writes the number then the token name to `buff` and
/// returns these as separate strings
fn fmt_amount(
    neg: bool,
    mag: u128,
    token_id: TokenId,
    buff: &mut [u8],
) -> Result<(&str, &str), Error> {
    // Unknown tokens are displayed as raw (scalar 1) integers
    let scalar = get_token_info(token_id)
        .map(|v| v.scalar)
        .unwrap_or(1)
        .max(1) as u128;
    let (int, frac) = (mag / scalar, mag % scalar);

    // Fractional digits, zero padded with trailing zeros trimmed
    let mut fdigits = [0u8; MAX_PLACES];
    let mut frac_len = 0;
    if frac != 0 {
        let (mut places, mut s) = (0, scalar);
        while s > 1 && places < MAX_PLACES {
            s /= 10;
            places += 1;
        }

        let mut f = frac;
        for i in (0..places).rev() {
            fdigits[i] = b'0' + (f % 10) as u8;
            f /= 10;
        }

        frac_len = places;
        while frac_len > 0 && fdigits[frac_len - 1] == b'0' {
            frac_len -= 1;
        }
    }

    // Length of the number (sign, integer part, decimal point and every
    // fractional digit) and of the token name
    let int_len = neg as usize + digits(int);
    let num_len = match frac_len {
        0 => int_len,
        n => int_len + 1 + n,
    };

    let id = *token_id.deref();
    let label_len = match id {
        0 => 3,
        1 => 4,
        id => 2 + digits(id as u128),
    };

    // Both must fit the buffer in full, a value is never shortened to fit
    if num_len + label_len > buff.len() {
        return Err(Error::EncodingFailed);
    }

    // Write sign and integer part
    let mut n = 0;
    if neg {
        buff[0] = b'-';
        n = 1;
    }
    let mut v = int;
    for i in (n..int_len).rev() {
        buff[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    n = int_len;

    // Write decimal point and fractional digits
    if frac_len > 0 {
        buff[n] = b'.';
        n += 1;
        for d in &fdigits[..frac_len] {
            buff[n] = *d;
            n += 1;
        }
    }

    // Write token name following the number
    let r = match id {
        // NOTE THAT NAME STRINGS MUST BE HARDCODED TO AVOID PIC issues with the ledger
        0 => emstr::write!(&mut buff[num_len..], "MOB"),
        1 => emstr::write!(&mut buff[num_len..], "eUSD"),
        id => emstr::write!(&mut buff[num_len..], '(', id, ')'),
    };
    match r {
        Ok(l) if l == label_len => (),
        _ => return Err(Error::EncodingFailed),
    }

    let buff: &[u8] = buff;
    let (num, label) = (&buff[..num_len], &buff[num_len..][..label_len]);

    match (from_utf8(num), from_utf8(label)) {
        (Ok(num), Ok(label)) => Ok((num, label)),
        _ => Err(Error::EncodingFailed),
    }
}

#[cfg(test)]
mod test {
    use alloc::{format, string::String, vec::Vec};

    use mc_transaction_types::TokenId;

    use super::*;

    fn tok(id: u64) -> TokenId {
        TokenId::from(id)
    }

    /// Format a signed value, returning the owned number and token name
    fn fmt(value: i128, id: u64) -> (String, String) {
        let mut buff = [0u8; TOKEN_VAL_MAX_LEN];
        let (n, t) = fmt_token_val(value, tok(id), &mut buff).unwrap();
        (String::from(n), String::from(t))
    }

    /// Format an unsigned value, returning the owned number and token name
    fn fmt_unsigned(value: u128, id: u64) -> (String, String) {
        let mut buff = [0u8; TOKEN_VAL_MAX_LEN];
        let (n, t) = fmt_token_val_unsigned(value, tok(id), &mut buff).unwrap();
        (String::from(n), String::from(t))
    }

    fn check(tests: &[(u64, i128, &str, &str)]) {
        for (id, v, num, token) in tests {
            let (n, t) = fmt(*v, *id);
            assert_eq!((n.as_str(), t.as_str()), (*num, *token), "{v} ({id})");

            // Non-negative values format identically via the unsigned helper
            if *v >= 0 {
                let (n, t) = fmt_unsigned(*v as u128, *id);
                assert_eq!((n.as_str(), t.as_str()), (*num, *token), "{v} ({id})");
            }
        }
    }

    const MOB: i128 = SCALAR_MOB as i128;

    #[test]
    fn fmt_mob() {
        check(&[
            (0, 0, "0", "MOB"),
            (0, 1, "0.000000000001", "MOB"),
            (0, -1, "-0.000000000001", "MOB"),
            (0, 10_000_000, "0.00001", "MOB"),
            (0, 10_020_000, "0.00001002", "MOB"),
            (0, 10_000_001, "0.000010000001", "MOB"),
            (0, -40_000_000, "-0.00004", "MOB"),
            (0, 400 * MOB, "400", "MOB"),
            (0, 400 * MOB + 10_000, "400.00000001", "MOB"),
            // Previously shown as `400.0000000000..`
            (0, 400 * MOB + 1, "400.000000000001", "MOB"),
            (0, -12_345_678_901 * MOB, "-12345678901", "MOB"),
            (
                0,
                123_456_789_012 * MOB + 500_000_000_000,
                "123456789012.5",
                "MOB",
            ),
            // Largest output (u64::MAX), previously `18446744.07370..`
            (0, u64::MAX as i128, "18446744.073709551615", "MOB"),
            (0, -(u64::MAX as i128), "-18446744.073709551615", "MOB"),
            // Largest total over the 16 records of a report
            (0, 16 * u64::MAX as i128, "295147905.17935282584", "MOB"),
            (0, -16 * u64::MAX as i128, "-295147905.17935282584", "MOB"),
        ]);
    }

    #[test]
    fn fmt_eusd() {
        check(&[
            (1, 0, "0", "eUSD"),
            (1, 1, "0.000001", "eUSD"),
            (1, 1_000_000, "1", "eUSD"),
            (1, 1_500_000, "1.5", "eUSD"),
            (1, -1_000_001, "-1.000001", "eUSD"),
            // Previously shown as `123456789012.3..`
            (1, 123_456_789_012_345_678, "123456789012.345678", "eUSD"),
            (1, u64::MAX as i128, "18446744073709.551615", "eUSD"),
            (1, -16 * u64::MAX as i128, "-295147905179352.82584", "eUSD"),
        ]);
    }

    #[test]
    fn fmt_unknown_token() {
        // Unknown tokens have no scalar, values are raw integers
        check(&[
            (2, 0, "0", "(2)"),
            (2, 5, "5", "(2)"),
            (2, -5, "-5", "(2)"),
            (1234, 1, "1", "(1234)"),
            // Previously shown as `12345678901234..`
            (2, 123_456_789_012_345, "123456789012345", "(2)"),
            (2, u64::MAX as i128, "18446744073709551615", "(2)"),
            (2, -16 * u64::MAX as i128, "-295147905179352825840", "(2)"),
            (u64::MAX, 7, "7", "(18446744073709551615)"),
        ]);
    }

    /// Every value fits [TOKEN_VAL_MAX_LEN], shorter buffers are an error
    /// rather than a shortened value
    #[test]
    fn fmt_buffer_len() {
        const E: Error = Error::EncodingFailed;

        // Longest values of each kind
        for id in [0, 1, 2, u64::MAX] {
            let mut buff = [0u8; TOKEN_VAL_MAX_LEN];
            for v in [i128::MAX, i128::MIN] {
                let (n, t) = fmt_token_val(v, tok(id), &mut buff).unwrap();
                assert!(n.len() + t.len() < TOKEN_VAL_MAX_LEN);
            }
            let (n, t) = fmt_token_val_unsigned(u128::MAX, tok(id), &mut buff).unwrap();
            assert!(n.len() + t.len() < TOKEN_VAL_MAX_LEN);
        }

        // `400.000000000001` and `MOB` require exactly 19 bytes
        let mut buff = [0u8; 19];
        assert_eq!(
            fmt_token_val(400 * MOB + 1, tok(0), &mut buff),
            Ok(("400.000000000001", "MOB"))
        );
        assert_eq!(
            fmt_token_val(400 * MOB + 1, tok(0), &mut buff[..18]),
            Err(E)
        );
        assert_eq!(fmt_token_val(400 * MOB + 1, tok(0), &mut buff[..3]), Err(E));
        assert_eq!(fmt_token_val_unsigned(1, tok(0), &mut []), Err(E));
    }

    /// Reference rendering of the number of a value
    fn reference(neg: bool, mag: u128, scalar: u128) -> String {
        let sign = if neg { "-" } else { "" };
        let int = format!("{sign}{}", mag / scalar);
        let frac = mag % scalar;

        if frac == 0 {
            return int;
        }

        let places = scalar.ilog10() as usize;
        let f = format!("{frac:0places$}");
        format!("{int}.{}", f.trim_end_matches('0'))
    }

    /// Parse the displayed number back to a sign and magnitude
    fn parse(num: &str, scalar: u128) -> (bool, u128) {
        let (neg, num) = match num.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, num),
        };
        let (int, frac) = num.split_once('.').unwrap_or((num, ""));

        let places = scalar.ilog10() as usize;
        assert!(frac.len() <= places, "{num}");
        let frac = format!("{frac:0<places$}");
        let frac = if places == 0 {
            0
        } else {
            frac.parse::<u128>().unwrap()
        };

        (neg, int.parse::<u128>().unwrap() * scalar + frac)
    }

    const TOKEN_CASES: [(u64, u128, &str); 4] = [
        (0, 1_000_000_000_000, "MOB"),
        (1, 1_000_000, "eUSD"),
        (2, 1, "(2)"),
        (123_456, 1, "(123456)"),
    ];

    /// Check a value against the formatting invariants for each token: the
    /// token name is as expected and the number is exactly the value (parsing
    /// back to the original)
    fn check_value(neg: bool, mag: u128) {
        // There is no negative zero
        let neg = neg && mag != 0;

        for (id, scalar, label) in TOKEN_CASES {
            let exact = reference(neg, mag, scalar);

            // Signed and unsigned helpers, where the value is representable
            let mut outs = Vec::new();
            if !neg {
                outs.push(fmt_unsigned(mag, id));
            }
            if mag <= i128::MAX as u128 {
                let v = mag as i128;
                outs.push(fmt(if neg { -v } else { v }, id));
            }

            for (num, token) in outs {
                assert_eq!(token, label, "{num}");
                assert_eq!(num, exact);

                // And this round trips to the original value
                let (n, m) = parse(&num, scalar);
                assert_eq!(m, mag, "{num}");
                assert_eq!(n, neg, "{num}");
            }
        }
    }

    /// Randomised check that no digit of a value is ever dropped or altered
    #[test]
    fn fmt_is_lossless() {
        // Boundaries, including the largest values a report can contain
        // (sums over 16 records of u64 amounts) and of the types
        let max_total = 16 * u64::MAX as u128;
        for mag in [
            0,
            1,
            9,
            10,
            u64::MAX as u128 - 1,
            u64::MAX as u128,
            u64::MAX as u128 + 1,
            max_total - 1,
            max_total,
            i128::MAX as u128,
            u128::MAX,
        ] {
            check_value(false, mag);
            check_value(true, mag);
        }

        // Powers of ten
        let mut p = 1u128;
        for _ in 0..38 {
            for mag in [p - 1, p, p + 1] {
                check_value(false, mag);
                check_value(true, mag);
            }
            p *= 10;
        }

        // Simple xorshift to avoid pulling in a dev-dependency
        let mut s = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s
        };

        for i in 0..20_000 {
            // Mix of magnitudes, including > u64 totals
            let bits = (next() % 128) as u32;
            let mag = ((next() as u128) << 64 | next() as u128) >> (127 - bits);

            check_value(i % 3 == 0, mag);
        }
    }

    #[test]
    fn displayable_text() {
        assert!(is_displayable_text(""));
        assert!(is_displayable_text("ssh://user@example.com:22/path?q=1"));
        assert!(is_displayable_text(" !~"));

        // Control characters, DEL and anything outside ASCII are refused
        assert!(!is_displayable_text("a\nb"));
        assert!(!is_displayable_text("a\tb"));
        assert!(!is_displayable_text("\x7f"));
        assert!(!is_displayable_text("caf\u{e9}"));
        assert!(!is_displayable_text("\u{1f600}"));
    }

    #[test]
    fn displayable_uri() {
        assert!(is_displayable_uri("ssh://user@example.com:22/path?q=1"));
        assert!(is_displayable_uri("!~"));

        // Empty, and spaces anywhere, are refused
        assert!(!is_displayable_uri(""));
        assert!(!is_displayable_uri(" "));
        assert!(!is_displayable_uri(" https://bank.com"));
        assert!(!is_displayable_uri("https://bank.com "));
        assert!(!is_displayable_uri("https://bank.com/a b"));

        // As is anything that is not displayable text
        assert!(!is_displayable_uri("a\nb"));
        assert!(!is_displayable_uri("\x7f"));
        assert!(!is_displayable_uri("caf\u{e9}"));
    }

    #[test]
    fn token_scalars_are_powers_of_ten() {
        for t in TOKENS {
            assert!(t.scalar > 0);
            let mut s = t.scalar;
            while s > 1 {
                assert_eq!(s % 10, 0, "scalar {} is not a power of ten", t.scalar);
                s /= 10;
            }
        }
    }
}
