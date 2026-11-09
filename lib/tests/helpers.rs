use std::{
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    str::FromStr,
    time::Duration,
};

use log::{debug, LevelFilter};
use portpicker::pick_unused_port;
use simplelog::SimpleLogger;

use ledger_lib::{
    info::{ConnInfo, Model as LedgerModel},
    transport::TcpInfo,
    LedgerHandle, LedgerInfo, LedgerProvider, Transport,
};
use ledger_sim::*;

const CONNECT_TIMEOUT_S: usize = 10;

// Setup speculos instance and TCP connector with an optional seed
pub async fn setup(seed: Option<String>) -> (GenericDriver, GenericHandle, LedgerHandle) {
    // Setup logging
    let log_level = match std::env::var("LOG_LEVEL").map(|v| LevelFilter::from_str(&v)) {
        Ok(Ok(l)) => l,
        _ => LevelFilter::Debug,
    };

    let log_cfg = simplelog::ConfigBuilder::new()
        .add_filter_ignore_str("bollard")
        .add_filter_ignore_str("reqwest")
        .build();

    let _ = SimpleLogger::init(log_level, log_cfg);

    // Find open ports
    let http_port = pick_unused_port().unwrap();
    let apdu_port = pick_unused_port().unwrap();

    // Determine model
    let model = match std::env::var("MODEL").map(|v| Model::from_str(&v)) {
        Ok(Ok(m)) => m,
        Ok(Err(_e)) => panic!("Invalid MODEL"),
        Err(_e) => Model::NanoSP,
    };

    // Fetch simulator mode
    let driver_mode = match std::env::var("DRIVER_MODE").map(|v| DriverMode::from_str(&v)) {
        Ok(Ok(l)) => l,
        Ok(Err(e)) => panic!("Invalid DRIVER_MODE: {e:?}"),
        _ => DriverMode::Docker,
    };

    // Select API level: the one of the C SDK that `ledger_device_sdk` builds the firmware with
    // (`api_level` in the ELF infos `cargo ledger build` prints).
    // TODO: find a canonical source for these
    let api_level = match model {
        Model::NanoSP => "27".to_string(),
        Model::NanoX => "27".to_string(),
        _ => panic!("unsupported model"),
    };

    println!("Using model: {model} ({driver_mode} driver)");

    // Setup simulator
    let mut speculos_opts = Options {
        http_port,
        apdu_port: Some(apdu_port),
        seed,
        model,
        api_level: Some(api_level),
        image: Some("ghcr.io/ledgerhq/ledger-app-builder/ledger-app-dev-tools:5.8.1".to_string()),
        //trace: true,
        display: Some(Display::Headless),
        ..Default::default()
    };

    // Setup app path from environment
    let nanoapp_path = std::env::var("NANOAPP").map(PathBuf::from);
    let nanoapp_root = std::env::var("NANOAPP_ROOT")
        .map(PathBuf::from)
        .unwrap_or(PathBuf::from("../fw"));

    let app_path = match (nanoapp_path, model) {
        // If we have a nanoapp env argument, use this directly
        (Ok(v), _) => v,
        // Otherwise look for target dir under NANOAPP_ROOT
        (_, Model::NanoSP) => nanoapp_root.join("target/nanosplus/release/app-mobilecoin"),
        (_, Model::NanoX) => nanoapp_root.join("target/nanox/release/app-mobilecoin"),
        _ => unimplemented!("Could not determine nanoapp file"),
    };

    // Check app exists
    if !app_path.is_file() {
        panic!("Could not load app: {}", app_path.display())
    }

    println!("Using firmware image: {}", app_path.display());

    // Setup seed from environment
    if let Ok(seed) = std::env::var("SEED") {
        speculos_opts.seed = Some(seed);
    }

    println!("Using app: {}", app_path.display(),);

    println!("Launching speculos (http port: {http_port} apdu port: {apdu_port})");

    // Start simulator and wait for a moment for launch
    let driver = match driver_mode {
        DriverMode::Local => GenericDriver::Local(LocalDriver::new()),
        DriverMode::Docker => {
            GenericDriver::Docker(DockerDriver::new().expect("Failed to setup docker driver"))
        }
    };
    let s = driver
        .run(app_path.to_str().unwrap(), speculos_opts)
        .await
        .expect("Simulator launch failed");

    // Setup ledger provider and TCP APDU connection info
    let mut provider = LedgerProvider::init().await;
    let info = LedgerInfo {
        model: match model {
            Model::NanoSP => LedgerModel::NanoSPlus,
            Model::NanoX => LedgerModel::NanoX,
            _ => panic!("unsupported model"),
        },
        conn: ConnInfo::Tcp(TcpInfo {
            addr: SocketAddr::new(Ipv4Addr::LOCALHOST.into(), apdu_port),
        }),
    };

    // Wait so the simulator has a chance to launch
    tokio::time::sleep(Duration::from_secs(3)).await;

    debug!("Connecting TCP APDU transport");

    // Connect to simulator APDU socket
    // This can take a variable amount of time in CI so we retry periodically
    // until the simulator is available.
    let mut device = None;
    for i in 0..CONNECT_TIMEOUT_S {
        // Attempt to connect to simulator
        match provider.connect(info.clone()).await {
            Ok(v) => {
                device = Some(v);
                break;
            }
            Err(_) if i < CONNECT_TIMEOUT_S - 1 => (),
            Err(e) => panic!("Failed to connect APDU socket {e:?}"),
        };

        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    let device = device.unwrap();

    // Press _something_ to dismiss `Review Pending` message
    for i in 0..CONNECT_TIMEOUT_S {
        match s.button(Button::Right, Action::PressAndRelease).await {
            Ok(_) => break,
            Err(_) if i < CONNECT_TIMEOUT_S - 1 => (),
            Err(e) => panic!("Failed to exit review pending state {e:?}"),
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    (driver, s, device)
}

/// Run unlock UI where required for tests
#[allow(unused)]
pub async fn approve_wallet_sync(h: &GenericHandle) {
    debug!("UI: Unlock");

    let buttons = &[
        // Right button to move from info to allow
        Button::Right,
        // Both buttons to select allow
        Button::Both,
    ];

    for b in buttons {
        h.button(*b, Action::PressAndRelease).await.unwrap();
    }
}

/// Enable blind signing via the app settings menu, required for tests that
/// set the transaction message directly (`TxSetMessage`) as the app rejects
/// these by default.
///
/// The menu position depends on prior button presses (the first press in
/// [setup] may or may not have moved the menu) so navigation is driven by
/// the text on screen rather than by a fixed button sequence.
#[allow(unused)]
pub async fn enable_blind_signing(h: &GenericHandle) {
    debug!("UI: Enable blind signing");

    // Move right through the main menu to settings, and enter
    press_until(h, Button::Right, "Settings").await;
    h.button(Button::Both, Action::PressAndRelease)
        .await
        .unwrap();

    // Move right to the blind signing entry, and toggle if not already enabled
    // (both buttons enter edit mode, right flips the value, both buttons exit)
    press_until(h, Button::Right, "Blind signing").await;
    if !screen_contains(h, "Enabled").await {
        for b in [Button::Both, Button::Right, Button::Both] {
            h.button(b, Action::PressAndRelease).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    assert!(
        screen_contains(h, "Enabled").await,
        "blind signing not enabled"
    );

    // Move right to the back entry, and exit to the main menu
    press_until(h, Button::Right, "Back").await;
    h.button(Button::Both, Action::PressAndRelease)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// Check whether the current screen contains the provided text
#[allow(unused)]
pub async fn screen_contains(h: &GenericHandle, text: &str) -> bool {
    let events = h.events(EventFilter::CurrentScreen).await.unwrap();
    events.iter().any(|e| e.text.contains(text))
}

/// Press a button until the provided text is shown on screen
pub async fn press_until(h: &GenericHandle, b: Button, text: &str) {
    for _ in 0..10 {
        if screen_contains(h, text).await {
            return;
        }

        h.button(b, Action::PressAndRelease).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let events = h.events(EventFilter::CurrentScreen).await.unwrap();
    let screen: Vec<_> = events.iter().map(|e| e.text.as_str()).collect();

    panic!("Failed to navigate to '{text}', screen: {screen:?}");
}

/// Run transaction approval UI where required for tests
// TODO: this will change with TxSummary support
#[allow(unused)]
pub async fn approve_tx_blind(h: &GenericHandle) {
    debug!("UI: Approve");

    // TODO: we could pull events / screenshots to check we're in the right place?

    let buttons = &[
        // Right button to move to warning screen
        Button::Right,
        // Right button to move to hash screen (page 1/2)
        Button::Right,
        // Right button to move to hash page 2/2
        Button::Right,
        // Right button to move to allow screen
        Button::Right,
        // Both buttons to select allow
        Button::Both,
    ];

    for b in buttons {
        h.button(*b, Action::PressAndRelease).await.unwrap();
    }
}
