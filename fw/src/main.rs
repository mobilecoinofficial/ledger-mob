// Copyright (c) 2022-2023 The MobileCoin Foundation

#![no_std]
#![no_main]
#![cfg_attr(feature = "alloc", feature(alloc_error_handler))]

extern crate rlibc;

#[cfg(feature = "alloc")]
extern crate alloc;

use core::mem::MaybeUninit;

use encdec::Encode;
use rand_compat::Wrap0_6;
use rand_core::{CryptoRng, UnwrapErr};

use ledger_device_sdk::ui::layout::{Layout, Location, StringPlace};
use ledger_device_sdk::{
    buttons::ButtonEvent,
    io::{self, ApduHeader, Reply, SyscallError},
    random::LedgerRng,
};
use ledger_proto::apdus::{AppFlags, AppInfoReq, AppInfoResp, DeviceInfoReq};

use ledger_mob_core::{
    apdu::{
        self,
        app_info::{
            AppFlags as MobAppFlags, AppInfoReq as MobAppInfoReq, AppInfoResp as MobAppInfoResp,
        },
        tx::FogId,
    },
    engine::{Engine, Error, Event, IdentState, Output, State},
};
use mc_core::consts::DEFAULT_SUBADDRESS_INDEX;

mod consts;
use consts::*;

mod platform;
use platform::*;

mod ui;
use ui::*;

const APDU_HEADER_LEN: usize = 5;

/// Engine context is global to mitigate stack-related issues in current ledger OS.
/// (in current releases if you use >8k of _stack_ on the nanosplus syscalls will
/// fail while on the nanox all memory access will fail)
/// This is exacerbated by rust/llvm failing to support NRVO or copy-elision
/// expect this to be resolved in the OS in future but, the workaround is not egregious...
static mut APP_CTX: MaybeUninit<AppCtx> = MaybeUninit::uninit();

/// Application RNG, the SDK's rand_core 0.6 [LedgerRng] adapted to
/// rand_core 0.10 via `rand-compat`.
///
/// TODO: use [LedgerRng] directly (and drop `rand-compat`) once
/// `ledger_device_sdk` supports rand_core 0.10, see:
/// <https://github.com/LedgerHQ/ledger-device-rust-sdk/pull/460>
pub(crate) type AppRng = UnwrapErr<Wrap0_6<LedgerRng>>;

/// Create a new [AppRng] instance
pub(crate) fn app_rng() -> AppRng {
    UnwrapErr(Wrap0_6(LedgerRng))
}

/// Container for app context to simplify global init
struct AppCtx {
    engine: Engine<LedgerDriver, AppRng>,
    ui: Ui,
    event: Event,
    output: Output,
}

// Setup ledger panic handler
ledger_device_sdk::set_panic!(ledger_device_sdk::exiting_panic);

#[no_mangle]
extern "C" fn sample_main() {
    // Setup comms and UI instances
    let mut comm = io::Comm::new();

    let mut ticks = 0u32;
    let mut lock_timeout = LOCK_TIMEOUT_S * TICKS_PER_S;
    let mut message_timeout = 0;

    let mut redraw = true;

    #[cfg(feature = "alloc")]
    platform::allocator::init();

    // non-nvm fog ID global must be pre-initialised
    #[cfg(not(feature = "nvm"))]
    platform::platform_set_fog_id(&FogId::MobMain);

    // Initialise and bind globally allocated contexts
    let (engine, ui, event, output) = unsafe {
        let p = &mut *(&raw mut APP_CTX).cast::<AppCtx>();

        Engine::init(&mut p.engine, LedgerDriver {}, app_rng());
        Ui::init(&mut p.ui);
        Event::init(&mut p.event);
        Output::init(&mut p.output);

        (&mut p.engine, &mut p.ui, &mut p.event, &mut p.output)
    };

    // Developer mode / pending review popup
    // must be cleared with user interaction
    #[cfg(feature = "pre-release")]
    {
        use ButtonEvent::*;

        clear_screen();
        "Pending Review".place(Location::Middle, Layout::Centered, false);
        screen_update();

        loop {
            let evt = comm.next_event::<ApduHeader>();

            match evt {
                io::Event::Button(LeftButtonRelease | RightButtonRelease | BothButtonsRelease) => {
                    break
                }
                io::Event::Command(_cmd) => {
                    comm.reply(SyscallError::Security);
                }
                _ => (),
            }
        }
    }

    // Run platform tests prior to init
    platform_tests(&mut comm);

    loop {
        // Wait for next event
        let evt = comm.next_event::<ApduHeader>();

        let last_state_is_message = ui.state.is_message();

        // Handle input events and update UI state
        match &evt {
            // Handle button presses
            io::Event::Button(btn) => {
                if handle_btn(engine, ui, btn) {
                    // Set redraw flag on changes
                    redraw = true
                }

                // Update timeout on button press
                lock_timeout = ticks.wrapping_add(LOCK_TIMEOUT_S * TICKS_PER_S);
            }
            // Handle incoming APDUs
            io::Event::Command(_hdr) => {
                if handle_apdu(engine, &mut comm, ui, event, output) {
                    // Set redraw flags on changes
                    redraw = true;
                }
            }
            // Handle ticks
            io::Event::Ticker => {
                // Update tick counter
                ticks = ticks.wrapping_add(1);

                // Return to menu state after message timeout
                if ui.state.is_message() && ticks >= message_timeout {
                    // Reset to menu state
                    ui.state = UiState::Menu;
                    redraw = true;

                    // Reset engine to init state, unless the host has
                    // since started a new operation (the message is stale)
                    if engine_done(engine.state()) {
                        engine.reset();
                    }
                }

                // Request pin entry after lock timeout
                if ticks == lock_timeout {
                    // Clear engine approval flag
                    engine.lock();

                    // Execute lock syscall (blocks on pin entry)
                    request_pin_validation();

                    // Reset timeout and redraw on re-entry
                    lock_timeout = ticks.wrapping_add(LOCK_TIMEOUT_S * TICKS_PER_S);
                    redraw = true;
                }
            }
        };

        // Set message timer on state entry
        if !last_state_is_message && ui.state.is_message() {
            message_timeout = ticks.wrapping_add(MESSAGE_TIMEOUT_S * TICKS_PER_S);
        }

        // Redraw UI on state change
        if redraw {
            ui.render(&*engine);
            redraw = false;
        }
    }
}

/// Check whether the engine has finished its current operation, so
/// dismissing a completion message may return it to the init state.
///
/// A message can outlive the operation it describes (eg. the host issues
/// `TxComplete` then immediately `TxInit`), in which case dismissing it
/// must not reset the operation now in progress.
fn engine_done(state: State) -> bool {
    state.is_idle() || state == State::Deny
}

/// Handle button events, returning true if UI should be redrawn
#[cfg_attr(feature = "noinline", inline(never))]
fn handle_btn<RNG: CryptoRng>(
    engine: &mut Engine<LedgerDriver, RNG>,
    ui: &mut Ui,
    btn: &ButtonEvent,
) -> bool {
    // Handle buttons depending on UI state
    let r = match ui.state {
        UiState::Menu => {
            // Handle menu selections
            ui.menu.update(btn).map_exit(|v| {
                match v {
                    MenuState::Address => {
                        // Fetch subaddress from engine
                        let fog_id = platform_get_fog_id();
                        let s = engine.get_subaddress(0, DEFAULT_SUBADDRESS_INDEX, fog_id);

                        // Set UI state to display subaddress
                        ui.state = UiState::Address(Address::new(
                            &s.address,
                            s.fog_id,
                            s.fog_sig.as_ref().map(|s| s.as_slice()).unwrap_or(&[]),
                        ));
                    }
                    MenuState::Version => ui.state = UiState::AppInfo(AppInfo::new()),
                    MenuState::Settings => {
                        let fog_id = platform_get_fog_id();
                        ui.state =
                            UiState::Settings(Settings::new(fog_id, engine.blind_signing_enabled()))
                    }
                    MenuState::Exit => ledger_device_sdk::exit_app(0),
                    _ => (),
                }
            });
            // Force redraw
            UiResult::Update
        }
        UiState::Address(ref mut a) => a.update(btn),
        UiState::KeyRequest(ref mut a) => {
            a.update(btn).map_exit(|v| {
                // Unlock engine on approval
                if *v {
                    engine.unlock()
                }
            })
        }
        #[cfg(feature = "ident")]
        UiState::IdentRequest(ref mut a) => {
            let r = a.update(btn, engine);
            let digest = &a.digest;
            r.map_exit(|v| {
                // Set ident approval (bound to the displayed request)
                engine.ident_approve(*v, digest);
            })
        }
        UiState::TxRequest(ref mut a) => {
            let r = a.update(btn, engine);
            let digest = &a.digest;
            r.map_exit(|v| {
                // Approve or deny transaction (bound to the displayed request)
                match *v {
                    true => engine.approve(digest),
                    false => engine.deny(),
                }
            })
        }
        #[cfg(feature = "summary")]
        UiState::TxSummaryRequest(ref mut a) => {
            let r = a.update(btn, engine);
            let digest = &a.digest;
            r.map_exit(|v| {
                // Approve or deny transaction (bound to the displayed request)
                match *v {
                    true => engine.approve(digest),
                    false => engine.deny(),
                }
            })
        }
        UiState::Progress(ref mut a) => {
            a.update(btn).map_exit(|v| {
                // Cancel transaction in progress
                match *v {
                    true => (),
                    false => engine.deny(),
                }
            })
        }
        UiState::Message(ref mut a) => {
            a.update(btn).map_exit(|_| {
                // Reset engine on message clear, unless the host has
                // since started a new operation (the message is stale)
                if engine_done(engine.state()) {
                    engine.reset()
                }
            })
        }
        UiState::AppInfo(ref mut a) => a.update(btn),
        UiState::Settings(ref mut a) => {
            let r = a.update(btn);

            // Each setting is applied when the user backs out of editing it
            // rather than on exiting the page, as the host can replace this
            // page and a completed change must not be lost (MOB-2026-M2)

            // Update fog id (only written on change to avoid needless NVM writes)
            let fog_id = a.applied_fog_id();
            if fog_id != platform_get_fog_id() {
                platform_set_fog_id(&fog_id);
            }

            // Update blind signing (session-scoped, disabled on app start)
            engine.set_blind_signing(a.applied_blind_signing());

            r
        }
    };

    // Handle ui results
    match ui.state {
        UiState::Address(..)
        | UiState::KeyRequest(..)
        | UiState::TxRequest(..)
        | UiState::Progress(..)
        | UiState::Message(..)
        | UiState::AppInfo(..)
        | UiState::Settings(..)
            if r.is_exit() =>
        {
            ui.state = UiState::Menu;
            true
        }
        #[cfg(feature = "summary")]
        UiState::TxSummaryRequest(..) if r.is_exit() => {
            ui.state = UiState::Menu;
            true
        }
        #[cfg(feature = "ident")]
        UiState::IdentRequest(..) if r.is_exit() => {
            ui.state = UiState::Menu;
            true
        }
        _ => r == UiResult::Update,
    }
}

/// Handle APDU commands, returning true if UI should be redrawn
#[cfg_attr(feature = "noinline", inline(never))]
fn handle_apdu<RNG: CryptoRng>(
    engine: &mut Engine<LedgerDriver, RNG>,
    comm: &mut io::Comm,
    ui: &mut Ui,
    evt: &mut Event,
    output: &mut Output,
) -> bool {
    use apdu::*;

    let mut render = false;

    // Skip empty / short APDUs
    if comm.rx < APDU_HEADER_LEN {
        return false;
    }

    // Read class and instruction
    let (cla, ins) = (comm.apdu_buffer[0], comm.apdu_buffer[1]);

    // Handle generic and ledger standard commands
    match (cla, ins) {
        // Ledger standard application info
        (AppInfoReq::CLA | 0, AppInfoReq::INS) => {
            let r = AppInfoResp::new(APP_NAME, APP_VERSION, AppFlags::empty());
            match r.encode(&mut comm.io_buffer) {
                Ok(n) => {
                    comm.tx_length = n;
                    comm.reply_ok();
                }
                Err(_e) => {
                    let r = 0x6d00 | (Error::EncodingFailed as u8) as u16;
                    comm.reply(Reply(r));
                }
            }

            return false;
        }
        // Ledger standard device info
        (DeviceInfoReq::CLA, DeviceInfoReq::INS) => {
            match fetch_encode_device_info(&mut comm.io_buffer) {
                Ok(n) => {
                    comm.tx_length = n;
                    comm.reply_ok();
                }
                Err(_e) => {
                    let r = 0x6d00 | (Error::EncodingFailed as u8) as u16;
                    comm.reply(Reply(r));
                }
            }

            return false;
        }
        // Ledger exit app command
        (0xb0, 0xa7) => {
            ledger_device_sdk::exit_app(0);
        }
        // MobileCoin application info
        (MobAppInfoReq::CLA, MobAppInfoReq::INS) => {
            let mut flags = app_flags();
            flags.set(MobAppFlags::UNLOCKED, engine.is_unlocked());
            flags.set(MobAppFlags::BLIND_SIGNING, engine.blind_signing_enabled());

            let r = MobAppInfoResp::new(MOB_PROTO_VERSION, APP_NAME, APP_VERSION, flags);
            match r.encode(&mut comm.io_buffer) {
                Ok(n) => {
                    comm.tx_length = n;
                    comm.reply_ok();
                }
                Err(_e) => {
                    let r = 0x6d00 | (Error::EncodingFailed as u8) as u16;
                    comm.reply(Reply(r));
                }
            }

            return false;
        }
        _ => (),
    }

    // Return error for other unhandled APDUs
    if cla != MOB_APDU_CLA {
        comm.tx_length = 0;
        comm.reply(SyscallError::NotSupported);
        return false;
    }

    // Handle engine / transaction commands

    // Decode APDUs to engine events
    *evt = match Event::parse(ins, &comm.apdu_buffer[APDU_HEADER_LEN..]) {
        Ok(v) => v,
        Err(_e) => {
            comm.reply(SyscallError::InvalidParameter);
            return false;
        }
    };

    // WIP: user acknowledgement screens etc.
    // to be moved once i've worked out how to wire this best
    let requires_unlock = match &evt {
        Event::GetWalletKeys { .. }
        | Event::GetSubaddressKeys { .. }
        | Event::GetKeyImage { .. } => true,
        // Memo HMACs require the same approval (MOB-2026-M3), in other states
        // the engine rejects these so must not replace the current page
        Event::TxSignMemo { .. } => matches!(engine.state(), State::BuildMemos(..)),
        _ => false,
    };
    if requires_unlock && !engine.is_unlocked() && !ui.state.is_key_request() {
        // Update UI to key request acknowledge state
        ui.state = UiState::KeyRequest(SyncApprover::new());

        // Return empty APDU to signify late response
        // TODO: check on how other apps do this
        comm.tx_length = 0;
        comm.reply_ok();

        return true;
    }

    // Update engine
    *output = match engine.update(evt) {
        Ok(v) => v,
        Err(e) => {
            // Replace the progress page when a transaction fails, rather
            // than leaving this stale. The message times out to the menu
            // and resets the engine.
            let failed = engine.state() == State::Error && ui.state.is_progress();
            if failed {
                ui.state = UiState::message("Transaction error");
            }

            let r = 0x6d00 | (e as u8) as u16;
            comm.reply(Reply(r));
            return failed;
        }
    };

    // Update UI based on engine state changes
    match engine.state() {
        // Update to identity approver on request
        #[cfg(feature = "ident")]
        State::Ident(IdentState::Pending) if !ui.state.is_ident_request() => {
            ui.state = UiState::IdentRequest(IdentApprover::new(engine.digest().clone()));
            render = true;
        }
        // Show identity state on changes
        #[cfg(feature = "ident")]
        State::Ident(IdentState::Approved) => {
            if !ui.state.is_message() {
                ui.state = UiState::message("challenge approved");
                render = true;
            }
        }
        #[cfg(feature = "ident")]
        State::Ident(IdentState::Denied) => {
            if !ui.state.is_message() {
                ui.state = UiState::message("challenge rejected");
                render = true;
            }
        }

        // Clear any stale message (eg. `Transaction Complete`) when a new
        // transaction is started, so the message timeout cannot outlive
        // the operation it describes
        State::BuildMemos(..) | State::SetMessage if ui.state.is_message() => {
            ui.state = UiState::Menu;
            render = true;
        }

        // Update to progress while loading transaction
        #[cfg(feature = "summary")]
        State::Summary(..) if !ui.state.is_progress() => {
            ui.state = UiState::Progress(Progress::new());
            render = true;
        }

        // Update to TX approval UI when engine state is pending
        State::Pending if !ui.state.is_tx_request() => match engine.report() {
            #[cfg(feature = "summary")]
            Some(r) => match TxSummaryApprover::new(r, engine.digest().clone()) {
                Ok(a) => {
                    ui.state = UiState::TxSummaryRequest(a);
                    render = true;
                }
                // Refuse transactions with a value the approver can not show
                // in full, these are never offered for approval (MOB-2026-M6).
                // The message times out to the menu and resets the engine.
                Err(e) => {
                    engine.deny();
                    ui.state = UiState::message("Cannot display TX");

                    let r = 0x6d00 | (e as u8) as u16;
                    comm.reply(Reply(r));
                    return true;
                }
            },
            _ => {
                ui.state = UiState::TxRequest(TxBlindApprover::new(engine.digest().clone()));
                render = true;
            }
        },

        // Update to progress while signing transaction
        State::SignRing(..) if !ui.state.is_progress() => {
            ui.state = UiState::Progress(Progress::new());
            render = true;
        }

        // Set complete message when transaction is complete
        State::Complete if !ui.state.is_message() => {
            ui.state = UiState::message("Transaction Complete");
            render = true;
        }

        // Set cancelled message when transaction is aborted
        State::Deny if !ui.state.is_message() => {
            ui.state = UiState::message("Transaction Cancelled");
            render = true;
        }

        _ => (),
    }

    // Never leave an approver displayed once the engine has left the
    // corresponding pending state (approvals are also digest-bound)
    let tx_stale = ui.state.is_tx_request() && engine.state() != State::Pending;
    #[cfg(feature = "ident")]
    let ident_stale =
        ui.state.is_ident_request() && engine.state() != State::Ident(IdentState::Pending);
    #[cfg(not(feature = "ident"))]
    let ident_stale = false;

    if tx_stale || ident_stale {
        ui.state = UiState::Menu;
        render = true;
    }

    // Re-render progress bars on updates
    if ui.state.is_progress() {
        render = true;
    }

    // Encode engine output to response APDU
    let n = match output.encode(&mut comm.io_buffer) {
        Ok(v) => v,
        Err(_e) => {
            comm.reply(SyscallError::Overflow);
            return false;
        }
    };

    // Send response
    comm.tx_length = n;
    comm.reply_ok();

    // Return render flag
    render
}

#[cfg_attr(feature = "noinline", inline(never))]
fn platform_tests(comm: &mut io::Comm) {
    clear_screen();

    // Ensure RNG is operating as expected
    if let Err(_e) = test_rng() {
        "ERROR".place(Location::Top, Layout::Centered, true);
        "RNG UNAVAILABLE".place(Location::Middle, Layout::Centered, false);
        "EXIT?".place(Location::Bottom, Layout::Centered, false);

        loop {
            let evt = comm.next_event::<ApduHeader>();

            match evt {
                io::Event::Button(_btn) => ledger_device_sdk::exit_app(30),
                io::Event::Command(_cmd) => {
                    comm.reply(SyscallError::Security);
                }
                _ => (),
            }
        }
    }

    // Test allocator
    #[cfg(feature = "alloc")]
    {
        let v = alloc::vec![0x11, 0x22, 0x33];
        drop(v);
    }
}
