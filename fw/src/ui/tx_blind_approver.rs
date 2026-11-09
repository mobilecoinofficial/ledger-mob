// Copyright (c) 2022-2023 The MobileCoin Foundation

use core::str::from_utf8;

use rand_core::CryptoRng;

use emstr::{helpers::Hex, EncodeStr};

use ledger_device_sdk::buttons::ButtonEvent;

use ledger_device_sdk::ui::{
    bagls::*,
    layout::{Draw, Layout, Location, StringPlace},
    screen_util,
};

use ledger_mob_core::engine::{Driver, Engine, TxDigest};

use super::{
    clear_screen,
    helpers::{fmt_title, tx_approve_page, tx_deny_page},
    UiResult,
};

/// Transaction hash length in bytes (see [Engine::message])
const HASH_LEN: usize = 32;
/// Hex characters per displayed line (4 bytes)
const LINE_LEN: usize = 8;
/// Lines per hash page
const NUM_LINES: usize = 4;
/// Pages required to show the whole hash (32 bytes = 64 hex chars = 2 x 4 x 8)
const HASH_PAGES: usize = HASH_LEN * 2 / (LINE_LEN * NUM_LINES);

/// UI Approval Element
///
/// Used for user-confirmation of key requests (and transactions, pending TxSummary availability)
#[derive(Clone, Debug, PartialEq)]
pub struct TxBlindApprover {
    state: ApproverState,
    /// Engine digest at approver creation, binds approval to the displayed request
    pub digest: TxDigest,
}

#[derive(Copy, Clone, Debug, PartialEq)]
enum ApproverState {
    Init,
    Warn,
    /// Page of the transaction hash
    Hash(usize),
    Allow,
    Deny,
}

impl TxBlindApprover {
    /// Create a new Approver with the provided message
    pub fn new(digest: TxDigest) -> Self {
        Self {
            state: ApproverState::Init,
            digest,
        }
    }

    /// Update [Approver] state, handling button events and returning the
    /// approval state on exit
    pub fn update<D: Driver, R: CryptoRng>(
        &mut self,
        btn: &ButtonEvent,
        engine: &Engine<D, R>,
    ) -> UiResult<bool> {
        match (self.state, btn) {
            // Init state, right button moves to warning
            (ApproverState::Init, ButtonEvent::RightButtonRelease) => {
                self.state = ApproverState::Warn
            }

            // Warning message, right button moves to hash display
            (ApproverState::Warn, ButtonEvent::LeftButtonRelease) => {
                self.state = ApproverState::Init
            }
            (ApproverState::Warn, ButtonEvent::RightButtonRelease) => {
                self.state = ApproverState::Hash(0)
            }

            // Hash display, left back a page (or to warning), right forward a
            // page, then to allow after the last page.
            // MOB-2026-M6.1: show complete transaction hash when blind signing
            (ApproverState::Hash(0), ButtonEvent::LeftButtonRelease) => {
                self.state = ApproverState::Warn
            }
            (ApproverState::Hash(n), ButtonEvent::LeftButtonRelease) => {
                self.state = ApproverState::Hash(n - 1)
            }
            // Without a hash to show there is no way forward to allow, only cancel
            (ApproverState::Hash(_), ButtonEvent::RightButtonRelease)
                if engine.message().is_none() =>
            {
                return UiResult::None
            }
            (ApproverState::Hash(n), ButtonEvent::RightButtonRelease) if n + 1 < HASH_PAGES => {
                self.state = ApproverState::Hash(n + 1)
            }
            (ApproverState::Hash(_), ButtonEvent::RightButtonRelease) => {
                self.state = ApproverState::Allow
            }

            // Allow state, left back to last hash page, both to approve, right to deny
            (ApproverState::Allow, ButtonEvent::LeftButtonRelease) => {
                self.state = ApproverState::Hash(HASH_PAGES - 1)
            }
            // Transaction can only be approved if there is a message
            (ApproverState::Allow, ButtonEvent::BothButtonsRelease)
                if engine.message().is_some() =>
            {
                return UiResult::Exit(true)
            }
            (ApproverState::Allow, ButtonEvent::RightButtonRelease) => {
                self.state = ApproverState::Deny
            }

            // Deny state, left back to allow, both to cancel
            (ApproverState::Deny, ButtonEvent::LeftButtonRelease) => {
                self.state = ApproverState::Allow
            }
            (ApproverState::Deny, ButtonEvent::BothButtonsRelease) => return UiResult::Exit(false),

            // All other states, both buttons exit and cancel transaction
            (_, ButtonEvent::BothButtonsRelease) => return UiResult::Exit(false),
            _ => return UiResult::None,
        }

        UiResult::Update
    }

    /// Render the [Approver] based on it's current internal state
    pub fn render<D: Driver, R: CryptoRng>(&self, engine: &Engine<D, R>) {
        use ApproverState::*;

        // Clear screen prior to display
        clear_screen();

        // Display arrows (no way forward from the hash page without a hash)
        if self.state != Init {
            LEFT_ARROW.shift_v(0).display();
        }
        let no_hash = matches!(self.state, Hash(_)) && engine.message().is_none();
        if self.state != Deny && !no_hash {
            RIGHT_ARROW.shift_v(0).display();
        }

        // Display pages
        match self.state {
            Init => {
                ["Transaction", "Request"].place(Location::Middle, Layout::Centered, false);
            }
            Warn => {
                [
                    "No summary available,",
                    "please verify the",
                    "transaction hash",
                ]
                .place(Location::Middle, Layout::Centered, false);
            }
            Hash(page) => match engine.message() {
                // Display the whole hash, hex encoded, a page at a time (MOB-2026-M6)
                Some(msg) => render_hash_page(msg, page),
                None => {
                    ["No transaction hash", "available, reject"].place(
                        Location::Middle,
                        Layout::Centered,
                        false,
                    );
                }
            },
            Deny => {
                tx_deny_page();
            }
            Allow => {
                tx_approve_page();
            }
        }

        // Update screen
        screen_util::screen_update();
    }
}

/// Render one page of the hex encoded hash: a title line followed by
/// `NUM_LINES` lines of `LINE_LEN` hex characters
#[cfg_attr(feature = "noinline", inline(never))]
fn render_hash_page(msg: &[u8], page: usize) {
    // Hex encode the whole hash
    let mut hex_buff = [0u8; HASH_LEN * 2];
    let hex = match emstr::write!(&mut hex_buff[..], Hex(msg)) {
        Ok(n) => from_utf8(&hex_buff[..n]).unwrap_or("INVALID_UTF8"),
        Err(_) => "ENCODE_ERR",
    };

    // Setup line buffer for display
    let mut line_buff = [""; NUM_LINES + 1];

    // Set title
    let mut title_buff = [0u8; 20];
    line_buff[0] = fmt_title("Tx hash", page, HASH_PAGES, &mut title_buff);

    // Write hash line by line, lines past the end of the encoding are left blank
    for (i, line) in line_buff[1..].iter_mut().enumerate() {
        let start = (page * NUM_LINES + i) * LINE_LEN;
        if let Some(l) = hex.get(start..start + LINE_LEN) {
            *line = l;
        }
    }

    // Render lines
    line_buff.place(Location::Middle, Layout::Centered, false);
}
