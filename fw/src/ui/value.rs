// Copyright (c) 2022-2023 The MobileCoin Foundation

//! Token values laid out for the nano (button) devices (MOB-2026-M6)
//!
//! A [Value] is the complete number (sign and every digit) of an amount
//! followed by the token name, on one line where they fit the display or
//! split in half over two where they do not. Lines are measured in pixels
//! with the device font, the value alphabet is far narrower than the worst
//! case that fixed character counts must assume. A value that does not fit
//! two lines is refused, it is never shortened.

use heapless::{String, Vec};

use ledger_device_sdk::ui::layout::{Layout, Location, StringPlace};

use ledger_mob_core::{
    engine::{Error, TokenId},
    helpers::{fmt_token_val, fmt_token_val_unsigned, TOKEN_VAL_MAX_LEN},
};

use super::text::{MAX_LINE_PX, MAX_ROWS};

/// Maximum lines used for a value
pub const MAX_VALUE_LINES: usize = 2;

/// Characters a value line can hold. The narrowest value glyph is 3 px and
/// at most three of those (sign, point, space) appear, digits are 6 px or
/// more, so [MAX_LINE_PX] is reached well within this.
const VALUE_LINE_LEN: usize = 24;

// A value page is a title, the value and (for outputs) an address
const _: () = assert!(2 + MAX_VALUE_LINES <= MAX_ROWS);

/// Shown in place of a value that can not be rendered in full. Approvers
/// refuse requests containing such a value before they are shown, this only
/// gives the fallible formatters something to draw.
pub const CANNOT_DISPLAY: &str = "CANNOT DISPLAY";

/// A line of a value
type Line = String<VALUE_LINE_LEN>;

/// The whole text of a value, anything longer can not fit the lines
type Whole = String<{ MAX_VALUE_LINES * VALUE_LINE_LEN }>;

/// A value laid out as display lines
#[derive(Clone, Debug, PartialEq)]
pub struct Value {
    lines: Vec<Line, MAX_VALUE_LINES>,
}

impl Value {
    /// Lay out a signed value (totals), an error if it can not be shown in
    /// full: [Error::EncodingFailed] from the formatter or
    /// [Error::NotDisplayable] if it does not fit the lines
    pub fn new(value: i128, token_id: TokenId) -> Result<Self, Error> {
        let mut buff = [0u8; TOKEN_VAL_MAX_LEN];
        let (number, token) = fmt_token_val(value, token_id, &mut buff)?;
        Self::from_parts(number, token)
    }

    /// Lay out an unsigned value (outputs, fees), see [Value::new]
    pub fn new_unsigned(value: u128, token_id: TokenId) -> Result<Self, Error> {
        let mut buff = [0u8; TOKEN_VAL_MAX_LEN];
        let (number, token) = fmt_token_val_unsigned(value, token_id, &mut buff)?;
        Self::from_parts(number, token)
    }

    /// Lay out a formatted number and token name.
    ///
    /// One line, `number token`, where that fits the display. Otherwise the
    /// text is split in half over two lines (the first takes the odd
    /// character). Returns [Error::NotDisplayable] if a half does not fit.
    fn from_parts(number: &str, token: &str) -> Result<Self, Error> {
        const E: Error = Error::NotDisplayable;

        let mut text = Whole::new();
        text.push_str(number).map_err(|_| E)?;
        text.push(' ').map_err(|_| E)?;
        text.push_str(token).map_err(|_| E)?;

        let mid = text.len().div_ceil(2);
        let halves = [text.get(..mid), text.get(mid..)];
        let whole = [Some(text.as_str())];
        let parts: &[Option<&str>] = if fits(&text) { &whole } else { &halves };

        let mut lines = Vec::new();
        for p in parts {
            let l = p.filter(|s| fits(s)).and_then(line).ok_or(E)?;
            lines.push(l).map_err(|_| E)?;
        }

        Ok(Self { lines })
    }

    /// Lines of the value in display order
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.lines.iter().map(|l| l.as_str())
    }

    /// Place a title and the lines of the value, centred
    pub fn place(&self, title: &str) {
        let mut rows: Vec<&str, MAX_ROWS> = Vec::new();

        // Capacity covers the title and MAX_VALUE_LINES
        let _ = rows.push(title);
        for l in self.lines() {
            let _ = rows.push(l);
        }

        rows.as_slice()
            .place(Location::Middle, Layout::Centered, false);
    }
}

/// A line holding `s`, `None` if it is too long for the line buffer
fn line(s: &str) -> Option<Line> {
    let mut l = Line::new();
    l.push_str(s).ok()?;
    Some(l)
}

/// Whether text fits a line of the display, measured with the device font
fn fits(s: &str) -> bool {
    s.compute_width(false) <= MAX_LINE_PX
}

/// Place a title and value, or [CANNOT_DISPLAY] for a value that could not
/// be laid out. A value is never partially shown.
pub fn place_value(title: &str, value: &Result<Value, Error>) {
    match value {
        Ok(v) => v.place(title),
        Err(_) => [title, CANNOT_DISPLAY].place(Location::Middle, Layout::Centered, false),
    }
}
