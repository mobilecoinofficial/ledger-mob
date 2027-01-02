// Copyright (c) 2022-2023 The MobileCoin Foundation

use core::str::from_utf8;

use rand_core::CryptoRng;
use strum::{Display, EnumCount};

use emstr::{helpers::Hex, EncodeStr};

use ledger_device_sdk::sys::buttons::ButtonEvent;

use ledger_device_sdk::ui::{
    bagls::*,
    bitmaps,
    layout::{Draw, Layout, Location, StringPlace},
    screen_util, SCREEN_WIDTH,
};

use ledger_mob_core::{
    engine::{
        Driver, Engine, Error, TokenId, TotalKind, TransactionEntity, TxDigest,
        TxSummaryUnblindingReport,
    },
    helpers::b58_encode_public_address,
};

use super::{
    clear_screen,
    helpers::{fmt_title, tx_approve_page, tx_deny_page, TITLE_LEN},
    place_value,
    text::{row_y, MAX_ROWS, ROW_HEIGHT},
    Address, UiResult, Value, CANNOT_DISPLAY,
};

/// Buffer length for the abbreviated address / short hash shown under an
/// output: `(` + 8 hex + `...` + 8 hex + `)` is 21 characters
const ADDR_BUFF_LEN: usize = 24;

/// UI Approval Element
///
/// Used for user-confirmation of key requests (and transactions, pending TxSummary availability)
#[derive(Clone, Debug, PartialEq)]
pub struct TxSummaryApprover {
    num_outputs: usize,
    num_totals: usize,
    state: TxSummaryApproverState,
    selected: bool,
    address: Option<Address<512>>,
    /// Engine digest at approver creation, binds approval to the displayed request
    pub digest: TxDigest,
}

#[derive(Copy, Clone, Debug, PartialEq, Display, EnumCount)]
enum TxSummaryApproverState {
    Init,
    Op(usize),
    Fee,
    Total(usize),
    Allow,
    Deny,
}

impl TxSummaryApprover {
    /// Create a new Approver for the provided report.
    ///
    /// Returns an error if any value of the report can not be shown in full,
    /// so the transaction can be refused rather than approved from a partial
    /// or mislabelled display (MOB-2026-M6)
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn new<const RECORDS: usize, const TOTALS: usize>(
        report: &TxSummaryUnblindingReport<RECORDS, TOTALS>,
        digest: TxDigest,
    ) -> Result<Self, Error> {
        // Refuse reports with no totals, the approver's page navigation
        // assumes at least one (MOB-2026-L1.3).
        //
        // A report may have no outputs: change is not listed as an output,
        // so a transaction that only pays our change address (consolidating
        // inputs, for example) has a fee and a total but nothing else to
        // show. The output pages are skipped for these.
        if report.totals.is_empty() {
            return Err(Error::NotDisplayable);
        }

        // Check every page with the layouts used to render these
        for (_entity, token_id, value) in report.outputs.iter() {
            Value::new_unsigned(*value, *token_id)?;
        }

        let fee = &report.network_fee;
        Value::new_unsigned(fee.value as u128, fee.token_id)?;

        for (token_id, kind, value) in report.totals.iter() {
            total_value(*value, kind, *token_id)?;
        }

        Ok(Self {
            digest,
            num_outputs: report.outputs.len(),
            num_totals: report.totals.len(),
            state: TxSummaryApproverState::Init,
            selected: false,
            address: None,
        })
    }

    /// Update [Approver] state, handling button events and returning the
    /// approval state on exit
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn update<D: Driver, R: CryptoRng>(
        &mut self,
        btn: &ButtonEvent,
        engine: &Engine<D, R>,
    ) -> UiResult<bool> {
        use TxSummaryApproverState::*;

        match (self.state, btn) {
            // Transaction overview (first page), skipping the output pages
            // where the report has no outputs
            (Init, ButtonEvent::RightButtonRelease) if self.num_outputs == 0 => self.state = Fee,
            (Init, ButtonEvent::RightButtonRelease) => self.state = Op(0),

            // Passthrough to address renderer if available
            (Op(_), ButtonEvent::BothButtonsRelease) if self.address.is_some() => {
                self.address = None
            }
            (Op(_), _) if self.address.is_some() => {
                let address = self.address.as_mut().unwrap();
                address.update(btn).map_exit(|_| ());
            }

            // List of operations
            (Op(0), ButtonEvent::LeftButtonRelease) => self.state = Init,
            (Op(n), ButtonEvent::LeftButtonRelease) => self.state = Op(n - 1),
            (Op(n), ButtonEvent::RightButtonRelease) if n + 1 < self.num_outputs => {
                self.state = Op(n + 1)
            }
            (Op(_n), ButtonEvent::RightButtonRelease) => self.state = Fee,

            // Select for operations with addresses
            (Op(n), ButtonEvent::BothButtonsRelease) if self.address.is_none() => {
                let report = match engine.report() {
                    Some(r) => r,
                    None => return UiResult::None,
                };

                // Bounds-safe lookup (MOB-2026-L1.3)
                let h = match report.outputs.get(n).map(|o| &o.0) {
                    Some(TransactionEntity::OurAddress(h)) => h,
                    Some(TransactionEntity::OtherAddress(h)) => h,
                    _ => return UiResult::None,
                };

                // Resolve address from short hash
                let s = match engine.address(h) {
                    Some(a) => a,
                    None => return UiResult::None,
                };

                // Setup address for rendering
                self.address = Some(Address::new(
                    &s.address,
                    s.fog_id,
                    s.fog_sig.as_ref().map(|s| s.as_slice()).unwrap_or(&[]),
                ));

                return UiResult::Update;
            }

            // Fee information
            // Bounds-safe navigation, `overflow-checks` are disabled in the
            // firmware so a wrapped index would not be caught, the guard
            // keeps `num_outputs - 1` from wrapping (MOB-2026-L1.3)
            (Fee, ButtonEvent::LeftButtonRelease) if self.num_outputs == 0 => self.state = Init,
            (Fee, ButtonEvent::LeftButtonRelease) => self.state = Op(self.num_outputs - 1),
            (Fee, ButtonEvent::RightButtonRelease) => self.state = Total(0),

            // List of totals
            (Total(0), ButtonEvent::LeftButtonRelease) => self.state = Fee,
            (Total(n), ButtonEvent::LeftButtonRelease) => self.state = Total(n - 1),
            (Total(n), ButtonEvent::RightButtonRelease) if n + 1 < self.num_totals => {
                self.state = Total(n + 1)
            }
            (Total(_n), ButtonEvent::RightButtonRelease) => self.state = Allow,

            // Approve page
            // Bounds-safe navigation (MOB-2026-L1.3)
            (Allow, ButtonEvent::LeftButtonRelease) => {
                self.state = Total(self.num_totals.saturating_sub(1))
            }
            (Allow, ButtonEvent::BothButtonsRelease) => return UiResult::Exit(true),
            (Allow, ButtonEvent::RightButtonRelease) => self.state = Deny,

            // Deny page
            (Deny, ButtonEvent::LeftButtonRelease) => self.state = Allow,
            (Deny, ButtonEvent::BothButtonsRelease) => return UiResult::Exit(false),

            // Both buttons pressed in other states cancels the request
            (_, ButtonEvent::BothButtonsRelease) => return UiResult::Exit(false),

            _ => return UiResult::None,
        }

        UiResult::Update
    }

    /// Render the [Approver] based on it's current internal state
    pub fn render<D: Driver, R: CryptoRng>(&self, engine: &Engine<D, R>) {
        use TxSummaryApproverState::*;
        let mut title_buff = [0u8; TITLE_LEN];

        let mut buff = [0u8; ADDR_BUFF_LEN];

        // Clear screen pre-render
        clear_screen();

        // Fetch transaction report
        let report = match engine.report() {
            Some(r) => r,
            None => {
                "NO SUMMARY AVAILABLE".place(Location::Middle, Layout::Centered, false);
                screen_util::screen_update();
                return;
            }
        };

        // Display arrows depending on page
        if self.state != Init {
            LEFT_ARROW.shift_v(0).display();
        }
        if self.state != Deny {
            RIGHT_ARROW.shift_v(0).display();
        }

        match self.state {
            Init => {
                ["Transaction", "Request"].place(Location::Middle, Layout::Centered, false);
            }
            Op(_n) if self.address.is_some() => {
                let address = self.address.as_ref().unwrap();
                address.render(engine);
            }
            Op(n) => {
                // Fetch balance change information, bounds-safe (MOB-2026-L1.3)
                let Some((entity, token_id, value)) = report.outputs.get(n) else {
                    "NO OUTPUT".place(Location::Middle, Layout::Centered, false);
                    screen_util::screen_update();
                    return;
                };

                // Lay out value and token id, in full over as many lines as
                // this requires (MOB-2026-M6)
                let value = Value::new_unsigned(*value, *token_id);

                match &entity {
                    // Balance changes to ourself or others
                    TransactionEntity::OurAddress(a) | TransactionEntity::OtherAddress(a) => {
                        // Switch heading depending on whether this is
                        // to an address we control
                        let heading = match &entity {
                            TransactionEntity::OurAddress(_) => "Receive",
                            TransactionEntity::OtherAddress(_) => "Send",
                            _ => unreachable!(),
                        };

                        let title_str = fmt_title(heading, n, self.num_outputs, &mut title_buff);

                        // Lookup address from cache
                        let addr_str = match engine.address(a) {
                            Some(c) => {
                                // Encode in b58 form for display
                                let b58 = b58_encode_public_address::<512>(
                                    &c.address,
                                    c.fog_id.url(),
                                    c.fog_sig.as_ref().map(|v| &v[..]).unwrap_or(&[]),
                                );

                                // Write to display string
                                match b58 {
                                    Ok(v) => fmt_b58_addr(&v, &mut buff),
                                    Err(_) => "B58 ENCODE ERROR",
                                }
                            }
                            // If we don't have a cache match, display short hash
                            // NOTE: this _shouldn't_ be possible so long
                            // as the cache size is the same as the report size
                            None => fmt_short_hash(a.as_ref(), &mut buff),
                        };

                        // Display title / value / address
                        place_output(title_str, &value, addr_str);
                    }
                    // Swap outputs
                    TransactionEntity::Swap => {
                        let title_str = fmt_title("Swap", n, self.num_outputs, &mut title_buff);
                        place_value(title_str, &value);
                    }
                }
            }
            // Fees
            Fee => {
                let value = Value::new_unsigned(
                    report.network_fee.value as u128,
                    report.network_fee.token_id,
                );
                place_value("Fee", &value);
            }
            // Totals
            Total(n) => {
                // Fetch total information, bounds-safe (MOB-2026-L1.3)
                let Some((token_id, total_kind, value)) = report.totals.get(n) else {
                    "NO TOTAL".place(Location::Middle, Layout::Centered, false);
                    screen_util::screen_update();
                    return;
                };

                let value = total_value(*value, total_kind, *token_id);
                let title_str = fmt_title("Total", n, self.num_totals, &mut title_buff);
                place_value(title_str, &value);
            }
            Deny => {
                tx_deny_page();
            }
            Allow => {
                tx_approve_page();
            }
        }

        screen_util::screen_update();
    }
}

/// Lay out the value of a total, an error if this can not be shown in full.
///
/// Totals are presented as what we pay. Swap counterparty (`Sci`) totals are
/// elided by the engine today and must never be shown under this heading
/// (MOB-2026-M6), so a report that still contains one is refused as not
/// displayable. If MOB-2026-M7 stops eliding them, give them their own
/// heading here rather than refusing the transaction.
fn total_value(value: i128, kind: &TotalKind, token_id: TokenId) -> Result<Value, Error> {
    match kind {
        TotalKind::Ours => Value::new(value, token_id),
        TotalKind::Sci => Err(Error::NotDisplayable),
    }
}

/// Place an output page: the title, the value lines and the abbreviated
/// address, with a down arrow (both buttons open the full address) centred
/// in the bottom row of the page. Three rows are centred as usual, four are
/// top aligned (padded to a full page of [MAX_ROWS]) so the bottom row stays
/// clear for the arrow. A value that could not be laid out shows
/// [CANNOT_DISPLAY] with neither address nor arrow.
fn place_output(title: &str, value: &Result<Value, Error>, addr: &str) {
    let mut rows: heapless::Vec<&str, MAX_ROWS> = heapless::Vec::new();

    // Capacity covers the title, MAX_VALUE_LINES and the address
    let _ = rows.push(title);
    let v = match value {
        Ok(v) => v,
        Err(_) => {
            let _ = rows.push(CANNOT_DISPLAY);
            rows.as_slice()
                .place(Location::Middle, Layout::Centered, false);
            return;
        }
    };
    for l in v.lines() {
        let _ = rows.push(l);
    }
    let _ = rows.push(addr);

    if rows.len() > MAX_ROWS - 2 {
        while rows.push("").is_ok() {}
    }
    rows.as_slice()
        .place(Location::Middle, Layout::Centered, false);

    let glyph = &bitmaps::DOWN_ARROW;
    let x = (SCREEN_WIDTH - glyph.width as usize) / 2;
    let y = row_y(MAX_ROWS - 1) + (ROW_HEIGHT - glyph.height as usize) / 2;
    DOWN_ARROW.set_x(x as i16).set_y(y as i16).display();
}

fn fmt_b58_addr<'a>(addr: &str, buff: &'a mut [u8]) -> &'a str {
    let n = match emstr::write!(&mut buff[..], &addr[..8], "...", &addr[addr.len() - 8..]) {
        Ok(v) => v,
        Err(_) => return "ENCODE_ERR",
    };

    match from_utf8(&buff[..n]) {
        Ok(v) => v,
        Err(_) => "INVALID_UTF8",
    }
}

fn fmt_short_hash<'a>(addr: &[u8], buff: &'a mut [u8]) -> &'a str {
    let n = match emstr::write!(
        &mut buff[..],
        "(",
        Hex(&addr[..4]),
        "...",
        Hex(&addr[addr.len() - 4..]),
        ")"
    ) {
        Ok(v) => v,
        Err(_) => return "ENCODE_ERR",
    };

    match from_utf8(&buff[..n]) {
        Ok(v) => v,
        Err(_) => "INVALID_UTF8",
    }
}
