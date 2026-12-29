// Copyright (c) 2022-2023 The MobileCoin Foundation

use rand_core::CryptoRng;

use ledger_device_sdk::buttons::ButtonEvent;

use ledger_device_sdk::ui::{
    bagls::*,
    layout::{Draw, Layout, Location, StringPlace},
    screen_util,
};

use ledger_mob_core::engine::{Driver, Engine, TxDigest};

use super::{clear_screen, Text, UiResult};

/// UI Approval Element
///
/// Used for user-confirmation of identity challenge signing requests
#[derive(Clone, Debug, PartialEq)]
pub struct IdentApprover {
    state: ApproverState,
    /// Engine digest at approver creation, binds approval to the displayed request
    pub digest: TxDigest,
}

#[derive(Copy, Clone, Debug, PartialEq)]
enum ApproverState {
    Init,
    /// Page of the identity URI
    Uri(usize),
    /// Page of the challenge
    Challenge(usize),
    Allow,
    Deny,
}

/// Paging information for the pending identity request
#[derive(Copy, Clone, Debug, PartialEq)]
struct Pages {
    uri: usize,
    challenge: usize,
    /// Whether the request can be shown in full (and thus approved)
    displayable: bool,
}

impl Pages {
    fn new<D: Driver, R: CryptoRng>(engine: &Engine<D, R>) -> Self {
        // A missing identity request (stale approver) and challenges of any
        // length are handled without panicking, text is paged rather than
        // byte-sliced (MOB-2026-L1.9 fixed by MOB-2026-M6.2 / M6.3)
        match engine.ident() {
            Some(ident) => {
                // The engine refuses non-displayable URIs, this is the
                // last line of defence before the SDK font lookup
                let uri = Text::str(ident.uri());
                Self {
                    uri: uri.as_ref().map(|t| t.pages()).unwrap_or(1),
                    challenge: Text::hex(ident.challenge()).pages(),
                    displayable: uri.is_ok(),
                }
            }
            None => Self {
                uri: 1,
                challenge: 1,
                displayable: false,
            },
        }
    }
}

impl IdentApprover {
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
        use ApproverState::*;
        use ButtonEvent::*;

        let pages = Pages::new(engine);

        match (self.state, btn) {
            // Init state, right button moves to the URI
            (Init, RightButtonRelease) => self.state = Uri(0),

            // URI pages, left back a page (or to init), right forward a page,
            // then to the challenge after the last page.
            // The whole URI is shown, and without a displayable
            // request there is no way forward to allow, only cancel (MOB-2026-M6)
            (Uri(0), LeftButtonRelease) => self.state = Init,
            (Uri(n), LeftButtonRelease) => self.state = Uri(n - 1),
            (Uri(_), RightButtonRelease) if !pages.displayable => return UiResult::None,
            (Uri(n), RightButtonRelease) if n + 1 < pages.uri => self.state = Uri(n + 1),
            (Uri(_), RightButtonRelease) => self.state = Challenge(0),

            // Challenge pages, as for the URI, then to allow after the last page
            (Challenge(0), LeftButtonRelease) => self.state = Uri(pages.uri - 1),
            (Challenge(n), LeftButtonRelease) => self.state = Challenge(n - 1),
            (Challenge(_), RightButtonRelease) if !pages.displayable => return UiResult::None,
            (Challenge(n), RightButtonRelease) if n + 1 < pages.challenge => {
                self.state = Challenge(n + 1)
            }
            (Challenge(_), RightButtonRelease) => self.state = Allow,

            // Allow state, left back to the last challenge page, both to
            // approve (only for a displayable request), right to deny
            (Allow, LeftButtonRelease) => self.state = Challenge(pages.challenge - 1),
            (Allow, BothButtonsRelease) if pages.displayable => return UiResult::Exit(true),
            (Allow, RightButtonRelease) => self.state = Deny,

            // Deny state, left back to allow, both to cancel
            (Deny, LeftButtonRelease) => self.state = Allow,
            (Deny, BothButtonsRelease) => return UiResult::Exit(false),

            // All other states, both buttons exit and cancel the request
            (_, BothButtonsRelease) => return UiResult::Exit(false),
            _ => return UiResult::None,
        }

        UiResult::Update
    }

    /// Render the [Approver] based on it's current internal state
    pub fn render<D: Driver, R: CryptoRng>(&self, engine: &Engine<D, R>) {
        use ApproverState::*;

        let pages = Pages::new(engine);

        clear_screen();

        // Display arrows (no way forward from the request pages without a
        // displayable request)
        if self.state != Init {
            LEFT_ARROW.shift_v(0).display();
        }
        let blocked = matches!(self.state, Uri(_) | Challenge(_)) && !pages.displayable;
        if self.state != Deny && !blocked {
            RIGHT_ARROW.shift_v(0).display();
        }

        // Display information
        match self.state {
            Init => {
                ["Identity", "Request"].place(Location::Middle, Layout::Centered, false);
            }
            Uri(page) => match engine.ident().map(|i| Text::str(i.uri())) {
                // Display the whole URI, a page at a time (MOB-2026-M6)
                Some(Ok(uri)) => uri.place("URI", page),
                Some(Err(_)) => {
                    ["URI not displayable,", "reject"].place(
                        Location::Middle,
                        Layout::Centered,
                        false,
                    );
                }
                None => no_request_page(),
            },
            Challenge(page) => match engine.ident() {
                // Display the whole challenge, hex encoded, a page at a time (MOB-2026-M6)
                Some(ident) => Text::hex(ident.challenge()).place("Challenge", page),
                None => no_request_page(),
            },
            Deny => {
                "Reject challenge?".place(Location::Custom(16), Layout::Centered, false);
                CROSS_ICON.shift_v(8).shift_h((128 - 16) / 2).display();
            }
            Allow => {
                "Sign challenge?".place(Location::Custom(16), Layout::Centered, false);
                CHECKMARK_ICON.shift_v(8).shift_h((128 - 16) / 2).display();
            }
        }

        screen_util::screen_update();
    }
}

/// Shown when the engine no longer holds a pending identity request
fn no_request_page() {
    ["No identity request", "available, reject"].place(Location::Middle, Layout::Centered, false);
}
