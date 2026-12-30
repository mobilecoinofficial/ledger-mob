// Copyright (c) 2022-2026 The MobileCoin Foundation

//! Paged text for the nano (button) devices (MOB-2026-M6)
//!
//! [Text] is either a string or a byte slice shown as hex,
//! laid out over as many pages as it needs.

use core::str::from_utf8;

use emstr::{helpers::Hex, EncodeStr};

use ledger_device_sdk::{
    sys::GLYPH_icon_left_WIDTH,
    ui::{
        bagls::OUTER_PADDING,
        fonts::OPEN_SANS,
        layout::{Layout, Location, StringPlace},
        SCREEN_HEIGHT, SCREEN_WIDTH,
    },
};

use ledger_mob_core::{engine::Error, helpers::is_displayable_text};

use super::helpers::{fmt_title, TITLE_LEN};

/// Lines per page below the title line
pub const PAGE_LINES: usize = 4;

/// Display characters per line of paged text
/// 128 pixel wide display with characters up to 10 pixels wide
pub const TEXT_LINE_LEN: usize = 12;

/// Display characters per line of paged hex
/// 8 hex characters correspond to 4 bytes of data, which is nice and round
pub const HEX_LINE_LEN: usize = 8;

/// Longest line in display characters, the one source for buffer sizes
pub const MAX_LINE_LEN: usize = max(TEXT_LINE_LEN, HEX_LINE_LEN);

/// Display characters on a page, the size of every page buffer
pub const PAGE_LEN: usize = PAGE_LINES * MAX_LINE_LEN;

/// Pixels available to a centred line of text: the screen less the page
/// arrows at either edge and a pixel of clearance from each
pub const MAX_LINE_PX: usize =
    SCREEN_WIDTH - 2 * (OUTER_PADDING + GLYPH_icon_left_WIDTH as usize + 1);

/// Rows of text on a full page, the title and [PAGE_LINES] lines. This is
/// also the most the display fits, [StringPlace] for `[&str]` underflows
/// when centring more rows.
pub const MAX_ROWS: usize = PAGE_LINES + 1;

/// Row pitch of a full page: the font height, [StringPlace] adds no padding
/// above four rows
pub const ROW_HEIGHT: usize = OPEN_SANS[0].height as usize;

/// Top of row `i` on a full page of [MAX_ROWS] centred rows, matching
/// [StringPlace] for `[&str]`
pub const fn row_y(i: usize) -> usize {
    (SCREEN_HEIGHT - MAX_ROWS * ROW_HEIGHT) / 2 + i * ROW_HEIGHT
}

/// Hex characters per byte, the only place this ratio appears
const HEX_CHARS_PER_BYTE: usize = 2;
const _: () = assert!(HEX_LINE_LEN.is_multiple_of(HEX_CHARS_PER_BYTE));

/// `Ord::max` is not const
const fn max(a: usize, b: usize) -> usize {
    if a > b {
        a
    } else {
        b
    }
}

/// Content shown a page at a time.
///
/// A [Text] can only be constructed for content the device can show,
/// so holding one is proof that [Text::place] is safe.
#[derive(Copy, Clone, Debug, PartialEq)]
pub struct Text<'a>(Inner<'a>);

/// Internal representation of [Text] content, so we can have a correct-by-construction interface.
#[derive(Copy, Clone, Debug, PartialEq)]
enum Inner<'a> {
    /// Text, [TEXT_LINE_LEN] characters per line
    Str(&'a str),
    /// Bytes as lowercase hex, [HEX_LINE_LEN] characters per line
    Hex(&'a [u8]),
}

impl<'a> Text<'a> {
    /// Create a (string) Text instance, [Error::InvalidText] if the argument
    /// is not printable ASCII.
    pub fn str(s: &'a str) -> Result<Self, Error> {
        if is_displayable_text(s) {
            Ok(Self(Inner::Str(s)))
        } else {
            Err(Error::InvalidText)
        }
    }

    /// Create a (hex) Text instance.
    /// Bytes shown as lowercase hex which is always printable.
    pub const fn hex(b: &'a [u8]) -> Self {
        Self(Inner::Hex(b))
    }

    /// Number of pages required to show the whole value, at least one
    pub const fn pages(&self) -> usize {
        let n = self.0.len().div_ceil(self.0.page_len());
        if n == 0 {
            1
        } else {
            n
        }
    }

    /// Place one page: a `name  (page/pages)` title followed by up to
    /// [PAGE_LINES] lines. Lines past the end of the value are blank.
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn place(&self, name: &str, page: usize) {
        let mut page_buff = [0u8; PAGE_LEN];
        let bytes = self.0.page(page, &mut page_buff);

        // Title, then one row per line of the page (the bytes are printable
        // ASCII so every chunk is valid UTF-8, and `zip` caps the row count)
        let mut title_buff = [0u8; TITLE_LEN];
        let mut rows = [""; PAGE_LINES + 1];
        rows[0] = fmt_title(name, page, self.pages(), &mut title_buff);
        for (row, chunk) in rows[1..].iter_mut().zip(bytes.chunks(self.0.line_len())) {
            *row = from_utf8(chunk).unwrap_or("");
        }

        rows.place(Location::Middle, Layout::Centered, false);
    }
}

impl<'a> Inner<'a> {
    /// Length of the value in units (characters or bytes)
    const fn len(&self) -> usize {
        // Explicit inherent calls, `EncodeStr::len` is in scope and not const
        match self {
            Inner::Str(s) => str::len(s),
            Inner::Hex(b) => <[u8]>::len(b),
        }
    }

    /// Units shown per page, derived from the display geometry so page
    /// counts, line breaks and buffer sizes change together
    const fn page_len(&self) -> usize {
        match self {
            Inner::Str(_) => PAGE_LINES * TEXT_LINE_LEN,
            Inner::Hex(_) => PAGE_LINES * HEX_LINE_LEN / HEX_CHARS_PER_BYTE,
        }
    }

    /// Display characters per line
    const fn line_len(&self) -> usize {
        match self {
            Inner::Str(_) => TEXT_LINE_LEN,
            Inner::Hex(_) => HEX_LINE_LEN,
        }
    }

    /// Display bytes of `page`, empty past the end of the value. Hex is
    /// encoded into `buff`, which holds a full page of display characters.
    fn page<'b>(&self, page: usize, buff: &'b mut [u8; PAGE_LEN]) -> &'b [u8]
    where
        'a: 'b,
    {
        let v: &[u8] = match self {
            Inner::Str(s) => s.as_bytes(),
            Inner::Hex(b) => b,
        };
        let start = (page * self.page_len()).min(v.len());
        let v = &v[start..(start + self.page_len()).min(v.len())];

        match self {
            Inner::Str(_) => v,
            Inner::Hex(_) => match emstr::write!(&mut buff[..], Hex(v)) {
                Ok(n) => &buff[..n],
                Err(_) => b"ENCODE_ERR",
            },
        }
    }
}
