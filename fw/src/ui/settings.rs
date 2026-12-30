//! Settings page for application UI
//!

use rand_core::CryptoRng;

use ledger_device_sdk::buttons::ButtonEvent;
use ledger_device_sdk::ui::{
    bagls::*,
    layout::{Draw, Layout, Location, StringPlace},
    screen_util,
};

use ledger_mob_core::{
    apdu::tx::{FogId, FOG_IDS},
    engine::{Driver, Engine},
};

use super::{clear_screen, UiResult};

/// Settings entry indices, left / right move between entries and both
/// buttons select the entry for editing (or exit for `ENTRY_BACK`). While
/// editing, left / right cycle through the setting options and both buttons
/// apply the displayed option and return to entry selection.
const ENTRY_FOG: usize = 0;
const ENTRY_BLIND: usize = 1;
const ENTRY_BACK: usize = 2;

/// [Settings] page, provides Fog configuration and the blind signing toggle
#[derive(PartialEq, Clone, Debug)]
pub struct Settings {
    entry: usize,
    editing: bool,

    /// Displayed options, these differ from the applied
    /// settings only while a setting is being edited
    fog_id_index: usize,
    blind_signing: bool,

    /// Applied settings, updated on leaving edit mode
    applied_fog_id_index: usize,
    applied_blind_signing: bool,
}

impl Settings {
    pub fn new(fog_id: FogId, blind_signing: bool) -> Self {
        let fog_id_index = fog_id as usize;
        Self {
            entry: ENTRY_FOG,
            editing: false,
            fog_id_index,
            blind_signing,
            applied_fog_id_index: fog_id_index,
            applied_blind_signing: blind_signing,
        }
    }

    /// Applied blind signing setting
    pub fn applied_blind_signing(&self) -> bool {
        self.applied_blind_signing
    }

    /// Applied fog ID setting
    pub fn applied_fog_id(&self) -> FogId {
        FOG_IDS[self.applied_fog_id_index]
    }

    /// Handle button events. A setting change is applied when the user
    /// backs out of editing that setting rather than on exiting the page,
    /// see [Settings::applied_fog_id] and [Settings::applied_blind_signing]
    pub fn update(&mut self, btn: &ButtonEvent) -> UiResult {
        match (btn, self.editing, self.entry) {
            // Both buttons exit on the back entry
            (ButtonEvent::BothButtonsRelease, _, ENTRY_BACK) => UiResult::Exit(()),

            // Both buttons select a setting for editing
            (ButtonEvent::BothButtonsRelease, false, _) => {
                self.editing = true;
                UiResult::Update
            }

            // Both buttons while editing apply the displayed
            // option for this setting and return to selection
            (ButtonEvent::BothButtonsRelease, true, entry) => {
                match entry {
                    ENTRY_FOG => self.applied_fog_id_index = self.fog_id_index,
                    _ => self.applied_blind_signing = self.blind_signing,
                }
                self.editing = false;
                UiResult::Update
            }

            // While editing, left / right cycle through setting options
            (ButtonEvent::LeftButtonRelease, true, ENTRY_FOG) => {
                self.fog_id_index = (self.fog_id_index + FOG_IDS.len() - 1) % FOG_IDS.len();
                UiResult::Update
            }
            (ButtonEvent::RightButtonRelease, true, ENTRY_FOG) => {
                self.fog_id_index = (self.fog_id_index + 1) % FOG_IDS.len();
                UiResult::Update
            }
            (ButtonEvent::LeftButtonRelease | ButtonEvent::RightButtonRelease, true, _) => {
                self.blind_signing = !self.blind_signing;
                UiResult::Update
            }

            // Otherwise move through entries
            (ButtonEvent::LeftButtonRelease, false, _) if self.entry > ENTRY_FOG => {
                self.entry -= 1;
                UiResult::Update
            }
            (ButtonEvent::RightButtonRelease, false, _) if self.entry < ENTRY_BACK => {
                self.entry += 1;
                UiResult::Update
            }

            // Otherwise, no change
            _ => UiResult::None,
        }
    }

    pub fn render<D: Driver, R: CryptoRng>(&self, _engine: &Engine<D, R>) {
        // Clear screen
        clear_screen();

        if self.editing {
            // Options wrap, so always show both arrows
            LEFT_ARROW.shift_v(0).display();
            RIGHT_ARROW.shift_v(0).display();
        } else {
            // Show entry navigation arrows
            if self.entry > ENTRY_FOG {
                LEFT_ARROW.shift_v(0).display();
            }
            if self.entry < ENTRY_BACK {
                RIGHT_ARROW.shift_v(0).display();
            }

            // Show down icon on changeable settings
            if self.entry != ENTRY_BACK {
                DOWN_ARROW.shift_h(-60).shift_v(24).display();
            }
        }

        // Display current entry
        match self.entry {
            ENTRY_FOG => {
                // Resolve index to fog ID and string
                let name = fog_name(FOG_IDS[self.fog_id_index]);

                "Fog ID".place(Location::Custom(8), Layout::Centered, true);
                name.place(Location::Custom(26), Layout::Centered, false);
            }
            ENTRY_BLIND => {
                let state = if self.blind_signing {
                    "Enabled"
                } else {
                    "Disabled"
                };

                "Blind signing".place(Location::Custom(8), Layout::Centered, true);
                state.place(Location::Custom(26), Layout::Centered, false);
            }
            _ => {
                "Back".place(Location::Middle, Layout::Centered, true);
            }
        }

        // Update screen
        screen_util::screen_update();
    }
}

/// Resolve fog_id to string for display
fn fog_name(fog_id: FogId) -> &'static str {
    match fog_id {
        FogId::None => "None",
        FogId::MobMain => "MobileCoin MainNet",
        FogId::MobTest => "MobileCoin TestNet",
        FogId::SignalMain => "Signal MainNet",
        FogId::SignalTest => "Signal TestNet",
    }
}
