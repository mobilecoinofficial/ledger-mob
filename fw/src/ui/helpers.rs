// Copyright (c) 2022-2023 The MobileCoin Foundation

use core::str::from_utf8;

use emstr::{helpers::Hex, EncodeStr};

use ledger_device_sdk::ui::{
    bagls::*,
    gadgets,
    layout::{Draw, Layout, Location, StringPlace},
};

const TX_REQ_APPROVE: &str = "Approve Transaction?";
const TX_REQ_DENY: &str = "Reject Transaction?";

/// Clear screen wrapper that works both on hardware and speculos
/// (required as speculos doesn't support the full screen clear syscall,
/// and we want to run _exactly_ the same code on both)
pub fn clear_screen() {
    gadgets::clear_screen();
}

/// Tx approve page
pub fn tx_approve_page() {
    TX_REQ_APPROVE.place(Location::Custom(14), Layout::Centered, false);
    CHECKMARK_ICON.shift_v(6).shift_h((128 - 16) / 2).display();
}

/// Tx deny page
pub fn tx_deny_page() {
    TX_REQ_DENY.place(Location::Custom(14), Layout::Centered, false);
    CROSS_ICON.shift_v(6).shift_h((128 - 16) / 2).display();
}

/// Format a paged title line, `name  (index+1/total)`
pub fn fmt_title<'a>(name: &str, index: usize, total: usize, buff: &'a mut [u8]) -> &'a str {
    let n = match emstr::write!(&mut buff[..], name, "  (", index + 1, '/', total, ')') {
        Ok(v) => v,
        Err(_) => return "ENCODE_ERR",
    };

    match from_utf8(&buff[..n]) {
        Ok(v) => v,
        Err(_) => "INVALID_UTF8",
    }
}

/// Lines per page below the title line
pub const PAGE_LINES: usize = 4;
/// Characters per line of paged text
/// 128 pixel wide display with characters up to 10 pixels wide
pub const TEXT_LINE_LEN: usize = 12;
/// Hex characters per line of paged hex
/// 8 hex characters correspond to 4 bytes of data, which is nice and round
pub const HEX_LINE_LEN: usize = 8;

/// Bytes shown per hex page
const HEX_PAGE_BYTES: usize = PAGE_LINES * HEX_LINE_LEN / 2;
/// Characters shown per text page
const TEXT_PAGE_LEN: usize = PAGE_LINES * TEXT_LINE_LEN;

/// Number of pages required to show `len` characters of text, at least one
pub const fn text_pages(len: usize) -> usize {
    let n = len.div_ceil(TEXT_PAGE_LEN);
    if n == 0 {
        1
    } else {
        n
    }
}

/// Number of pages required to show `len` bytes as hex, at least one
pub const fn hex_pages(len: usize) -> usize {
    let n = len.div_ceil(HEX_PAGE_BYTES);
    if n == 0 {
        1
    } else {
        n
    }
}

/// Render a page of text
/// This renders a `name  (page/num_pages)` title followed by up to [PAGE_LINES]
/// lines of [TEXT_LINE_LEN] characters. Lines past the end of the text are blank,
/// slices that do not fall on character boundaries are skipped rather than panicking.
#[cfg_attr(feature = "noinline", inline(never))]
pub fn render_text_page(name: &str, text: &str, page: usize, num_pages: usize) {
    let mut lines = [""; PAGE_LINES];

    for (i, line) in lines.iter_mut().enumerate() {
        let start = (page * PAGE_LINES + i) * TEXT_LINE_LEN;
        let end = (start + TEXT_LINE_LEN).min(text.len());
        if let Some(l) = text.get(start..end) {
            *line = l;
        }
    }

    place_page(name, page, num_pages, &lines);
}

/// Render a page of bytes as lowercase hex
/// This renders a `name  (page/num_pages)` title followed by up to [PAGE_LINES]
/// lines of [HEX_LINE_LEN] hex characters. Lines past the end of the data are blank.
#[cfg_attr(feature = "noinline", inline(never))]
pub fn render_hex_page(name: &str, data: &[u8], page: usize, num_pages: usize) {
    // Hex encode only the bytes shown on this page
    let start = (page * HEX_PAGE_BYTES).min(data.len());
    let end = (start + HEX_PAGE_BYTES).min(data.len());

    let mut hex_buff: [u8; _] = [0u8; HEX_PAGE_BYTES * 2];
    let hex = match emstr::write!(&mut hex_buff[..], Hex(&data[start..end])) {
        Ok(n) => from_utf8(&hex_buff[..n]).unwrap_or("INVALID_UTF8"),
        Err(_) => "ENCODE_ERR",
    };

    let mut lines = [""; PAGE_LINES];
    for (i, line) in lines.iter_mut().enumerate() {
        let s = i * HEX_LINE_LEN;
        if let Some(l) = hex.get(s..s + HEX_LINE_LEN) {
            *line = l;
        }
    }

    place_page(name, page, num_pages, &lines);
}

/// Place a title line and [PAGE_LINES] lines, centred
fn place_page(name: &str, page: usize, num_pages: usize, lines: &[&str; PAGE_LINES]) {
    let mut title_buff = [0u8; 20];
    let title = fmt_title(name, page, num_pages, &mut title_buff);

    let mut line_buff = [""; PAGE_LINES + 1];
    line_buff[0] = title;
    line_buff[1..].copy_from_slice(lines);

    line_buff.place(Location::Middle, Layout::Centered, false);
}
