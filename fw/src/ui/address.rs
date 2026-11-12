use heapless::String;
use rand_core::CryptoRng;

use ledger_device_sdk::buttons::ButtonEvent;
use ledger_device_sdk::ui::{bagls::*, layout::Draw, screen_util};

use ledger_mob_core::{
    engine::{Driver, Engine, FogId},
    helpers::b58_encode_public_address,
};
use mc_core::account::PublicSubaddress;

use super::{
    clear_screen,
    helpers::{render_text_page, text_pages},
    UiResult,
};

/// Pager for rendering b58 encoded addresses
#[derive(Clone, Debug, PartialEq)]
pub struct Address<const N: usize> {
    value: String<N>,
    page: usize,
    num_pages: usize,
}

impl<const N: usize> Address<N> {
    #[cfg_attr(feature = "noinline", inline(never))]
    pub fn new(address: &PublicSubaddress, fog_id: FogId, fog_authority_sig: &[u8]) -> Self {
        // Encode address to string
        let value =
            b58_encode_public_address::<N>(address, fog_id.url(), fog_authority_sig).unwrap();

        // Compute number of pages for display
        let num_pages = text_pages(value.len());

        // Setup object
        Self {
            value,
            num_pages,
            page: 0,
        }
    }

    pub fn update(&mut self, btn: &ButtonEvent) -> UiResult<()> {
        // Update paging based on button inputs
        match btn {
            // Exit on both buttons pressed/released
            ButtonEvent::BothButtonsRelease => return UiResult::Exit(()),

            // Page forward (increment check to avoid integer overflow per MOB-06.5)
            ButtonEvent::RightButtonRelease if self.page + 1 < self.num_pages => self.page += 1,

            // Page back
            ButtonEvent::LeftButtonRelease if self.page > 0 => self.page -= 1,

            // Otherwise, no change
            _ => return UiResult::None,
        }

        UiResult::Update
    }

    pub fn render<D: Driver, R: CryptoRng>(&self, _engine: &Engine<D, R>) {
        // Clear screen
        clear_screen();

        // Show paging arrows
        if self.page != 0 {
            LEFT_ARROW.display();
        }
        if self.page < self.num_pages - 1 {
            RIGHT_ARROW.display();
        }

        // Render the current page of the address
        render_text_page("Address", &self.value, self.page, self.num_pages);

        // Update screen
        screen_util::screen_update();
    }
}
