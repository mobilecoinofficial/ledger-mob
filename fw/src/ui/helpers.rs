// Copyright (c) 2022-2023 The MobileCoin Foundation

use core::str::from_utf8;

use emstr::EncodeStr;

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

/// Buffer length for a paged title line, `name  (index+1/total)`
pub const TITLE_LEN: usize = 20;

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
