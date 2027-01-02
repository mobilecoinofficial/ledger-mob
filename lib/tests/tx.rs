use std::{path::PathBuf, time::Duration};

use log::{debug, info};

use mc_core::slip10::Mnemonic;

use ledger_lib::Device;
use ledger_mob_apdu::{
    app_info::{AppFlags, AppInfoReq, AppInfoResp},
    state::TxState,
    tx::{TxComplete, TxInfo, TxInfoReq, TxInit},
    wallet_keys::{WalletKeyReq, WalletKeyResp},
};
use ledger_mob_tests::transaction::{
    blind_message_length_retry, blind_signing_retry, refuses_pending_approval, retry_after_timeout,
    test, test_change_only, test_not_displayable, test_with_memos, TransactionExpectation,
    TRANSACTIONS,
};
use ledger_sim::*;

mod helpers;
use helpers::{approve_wallet_sync, enable_blind_signing, press_until, screen_contains, setup};

async fn tx<'a>(v: &TransactionExpectation<'a>, n: usize) -> anyhow::Result<()> {
    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Blind signing is disabled by default, enable via settings
    enable_blind_signing(&s).await;

    // Run transaction signing test
    test(t, || approve_tx(&s, n, BUTTONS_BLIND), v).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx1() -> anyhow::Result<()> {
    tx(&TRANSACTIONS[0], 1).await
}

#[tokio::test(flavor = "multi_thread")]
async fn tx2() -> anyhow::Result<()> {
    tx(&TRANSACTIONS[1], 2).await
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx3() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[2];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run transaction signing test
    test(t, || approve_tx(&s, 3, BUTTONS_SUMMARY), v).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx4() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[3];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run transaction signing test
    test(t, || approve_tx(&s, 3, BUTTONS_SUMMARY), v).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Change only transaction, consolidating inputs to our change address
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx5() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[4];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run transaction signing test
    test(t, || approve_tx(&s, 5, BUTTONS_CHANGE_ONLY), v).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx4_memos() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[3];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run transaction signing test with hardware signed memos
    test_with_memos(
        t,
        || approve_wallet_sync(&s),
        || approve_tx(&s, 3, BUTTONS_SUMMARY),
        v,
    )
    .await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check a transaction started while a completion message is displayed
/// is not reset when that message times out.
///
/// The host resets a prior session with `TxComplete` then immediately
/// issues `TxInit`, the `Transaction Complete` message from the former
/// must not reset the latter when it is dismissed.
#[tokio::test(flavor = "multi_thread")]
async fn tx_init_survives_message_timeout() -> anyhow::Result<()> {
    let mut buff = [0u8; 256];
    let timeout = Duration::from_secs(1);

    // Setup simulator
    let (d, s, mut t) = setup(None).await;

    // Start a transaction
    let r = t
        .request::<TxInfo>(TxInit::new(0, 1), &mut buff, timeout)
        .await?;
    assert_eq!(r.state, TxState::SignMemos);

    // Complete this, displaying the completion message
    let r = t.request::<TxInfo>(TxComplete, &mut buff, timeout).await?;
    assert_eq!(r.state, TxState::TxComplete);

    // Start a new transaction while the message is displayed
    let r = t
        .request::<TxInfo>(TxInit::new(0, 1), &mut buff, timeout)
        .await?;
    assert_eq!(r.state, TxState::SignMemos);

    // Wait for the message to time out (see `MESSAGE_TIMEOUT_S` in fw)
    tokio::time::sleep(Duration::from_secs(7)).await;

    // The new transaction must still be in progress
    let r = t.request::<TxInfo>(TxInfoReq, &mut buff, timeout).await?;
    assert_eq!(
        r.state,
        TxState::SignMemos,
        "transaction reset by message timeout"
    );

    // Complete transaction
    let r = t.request::<TxInfo>(TxComplete, &mut buff, timeout).await?;
    assert_eq!(r.state, TxState::TxComplete);

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check a new transaction cannot replace (or dismiss) one that is pending
/// approval on the device.
#[tokio::test(flavor = "multi_thread")]
async fn tx_init_refuses_pending_approval() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, t) = setup(None).await;

    // Blind signing is disabled by default, enable via settings
    enable_blind_signing(&s).await;

    // Run pending approval test
    refuses_pending_approval(t, || approve_tx(&s, 10, BUTTONS_BLIND)).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check blind signing is disabled by default, and can be enabled then
/// retried within a transaction (MOB-2026-M2)
#[tokio::test(flavor = "multi_thread")]
async fn tx_blind_signing_retry() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, mut t) = setup(None).await;

    // Check the app reports blind signing as disabled
    let mut buff = [0u8; 256];
    let info = t
        .request::<AppInfoResp>(AppInfoReq {}, &mut buff, Duration::from_secs(1))
        .await?;
    assert!(!info.flags.contains(AppFlags::BLIND_SIGNING));

    // Run rejection and retry test
    blind_signing_retry(
        t,
        || enable_blind_signing(&s),
        || approve_tx(&s, 12, BUTTONS_BLIND),
    )
    .await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check disabling blind signing applies once the user backs out of the
/// setting, and is not lost if the host replaces the settings page before
/// the user exits this (MOB-2026-M2)
#[tokio::test(flavor = "multi_thread")]
async fn blind_signing_disable_interrupted() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, mut t) = setup(None).await;
    let mut buff = [0u8; 256];
    let timeout = Duration::from_secs(1);

    enable_blind_signing(&s).await;
    let info = t
        .request::<AppInfoResp>(AppInfoReq {}, &mut buff, timeout)
        .await?;
    assert!(info.flags.contains(AppFlags::BLIND_SIGNING));

    // Return to the settings page and select disabled for blind signing
    press_until(&s, Button::Right, "Settings").await;
    s.button(Button::Both, Action::PressAndRelease).await?;
    press_until(&s, Button::Right, "Blind signing").await;
    s.button(Button::Both, Action::PressAndRelease).await?;
    press_until(&s, Button::Right, "Disabled").await;

    // The change is not applied while the setting is being edited
    let info = t
        .request::<AppInfoResp>(AppInfoReq {}, &mut buff, timeout)
        .await?;
    assert!(info.flags.contains(AppFlags::BLIND_SIGNING));

    // Back out of the setting to apply this, without exiting the settings page
    s.button(Button::Both, Action::PressAndRelease).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let info = t
        .request::<AppInfoResp>(AppInfoReq {}, &mut buff, timeout)
        .await?;
    assert!(!info.flags.contains(AppFlags::BLIND_SIGNING));

    // Replace the settings page with a key request
    let _ = t
        .request::<WalletKeyResp>(WalletKeyReq::new(0), &mut buff, timeout)
        .await;
    press_until(&s, Button::Left, "Sync Wallet?").await;

    // Blind signing must remain disabled
    let info = t
        .request::<AppInfoResp>(AppInfoReq {}, &mut buff, timeout)
        .await?;
    assert!(!info.flags.contains(AppFlags::BLIND_SIGNING));

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check a blind message with an invalid length is rejected, and can be
/// retried within the same transaction (MOB-2026-L7)
#[tokio::test(flavor = "multi_thread")]
async fn tx_blind_message_length_retry() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, t) = setup(None).await;

    // Blind signing is disabled by default, enable via settings
    enable_blind_signing(&s).await;

    // Run rejection and retry test
    blind_message_length_retry(t, || approve_tx(&s, 13, BUTTONS_BLIND)).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check a fog ID change applies once the user backs out of the setting, and
/// is not lost if the host replaces the settings page before the user exits this
#[tokio::test(flavor = "multi_thread")]
async fn fog_id_change_interrupted() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, mut t) = setup(None).await;
    let mut buff = [0u8; 256];
    let timeout = Duration::from_secs(1);

    // Open the settings page (this opens on the fog ID entry, matched by
    // value as the title is misread by the simulator OCR) and change the
    // fog ID, without exiting
    press_until(&s, Button::Right, "Settings").await;
    s.button(Button::Both, Action::PressAndRelease).await?;
    press_until(&s, Button::Right, "MainNet").await;

    s.button(Button::Both, Action::PressAndRelease).await?;
    press_until(&s, Button::Right, "TestNet").await;

    // Back out of the setting to apply this, without exiting the settings page
    s.button(Button::Both, Action::PressAndRelease).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // Replace the settings page with a key request
    let _ = t
        .request::<WalletKeyResp>(WalletKeyReq::new(0), &mut buff, timeout)
        .await;
    press_until(&s, Button::Left, "Sync Wallet?").await;

    // Complete the key request, returning to the menu
    approve_wallet_sync(&s).await;
    tokio::time::sleep(Duration::from_millis(200)).await;

    // The settings page must show the updated fog ID
    press_until(&s, Button::Right, "Settings").await;
    s.button(Button::Both, Action::PressAndRelease).await?;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(screen_contains(&s, "TestNet").await, "fog ID change lost");

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// Check a transaction can be retried following an approval timeout.
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx_retry_after_timeout() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[2];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run transaction retry test
    retry_after_timeout(t, || approve_tx(&s, 11, BUTTONS_SUMMARY), v).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// A summary with a value the device can not show in full is refused with an
/// error message, without reaching the approval screens (MOB-2026-M6)
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx_not_displayable() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[2];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Load a summary with an undisplayable fee, refused on completion
    test_not_displayable(t, v).await?;

    // The progress page is replaced by an error message
    s.wait_text("Cannot display TX", Duration::from_secs(5))
        .await?;

    let out_dir = PathBuf::from("../target/ui");
    let _ = std::fs::create_dir_all(&out_dir);
    let img = s.screenshot().await?;
    img.save(out_dir.join("tx-not-displayable.png"))?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

/// A transaction that only pays our change address (consolidating inputs,
/// for example) has no outputs to list. This is offered for approval with
/// the output pages skipped, rather than refused (MOB-2026-L1.3)
#[tokio::test(flavor = "multi_thread")]
#[cfg_attr(not(feature = "summary"), ignore = "requires summary feature to run")]
async fn tx_change_only() -> anyhow::Result<()> {
    let v = &TRANSACTIONS[4];

    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Load the summary, the only output pays our change address
    test_change_only(t, v).await?;

    let out_dir = PathBuf::from("../target/ui");
    let _ = std::fs::create_dir_all(&out_dir);

    // Walk the approver, each step is a button press and the page this must
    // land on. The overview moves straight to the fee (and back) as there
    // are no output pages.
    let steps: &[(Option<Button>, &str)] = &[
        (None, "Request"),
        (Some(Button::Right), "Fee"),
        (Some(Button::Left), "Request"),
        (Some(Button::Right), "Fee"),
        (Some(Button::Right), "Total  (1/1)"),
        (Some(Button::Right), "Approve Transaction?"),
        (Some(Button::Left), "Total  (1/1)"),
        (Some(Button::Left), "Fee"),
    ];

    for (i, (button, text)) in steps.iter().enumerate() {
        if let Some(b) = button {
            s.button(*b, Action::PressAndRelease).await?;
        }

        // Match on the current screen, the accumulated event list would
        // also match pages already visited
        s.wait_event(EventFilter::CurrentScreen, Duration::from_secs(5), &|e| {
            e.text.contains(text)
        })
        .await
        .map_err(|e| anyhow::anyhow!("step {i}: expected '{text}': {e:?}"))?;

        for page in ["Send", "Receive", "Swap", "NO OUTPUT"] {
            assert!(
                !screen_contains(&s, page).await,
                "step {i}: unexpected output page '{page}'"
            );
        }

        let img = s.screenshot().await?;
        img.save(out_dir.join(format!("tx-change-only.{i}.png")))?;
    }

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

const BUTTONS_BLIND: &[Button] = &[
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

const BUTTONS_SUMMARY: &[Button] = &[
    // Right button to show balance
    Button::Right,
    // Right button to show send
    Button::Right,
    // Right button to show fee
    Button::Right,
    // Right button to show allow
    Button::Right,
    // Both buttons to select allow
    Button::Both,
];

/// Approval for a change only transaction, there are no output pages
const BUTTONS_CHANGE_ONLY: &[Button] = &[
    // Right button to show fee
    Button::Right,
    // Right button to show balance
    Button::Right,
    // Right button to show allow
    Button::Right,
    // Both buttons to select allow
    Button::Both,
];

/// Run transaction approval UI where required for tests
// TODO: this will change with TxSummary support
#[allow(unused)]
pub async fn approve_tx(h: &GenericHandle, n: usize, buttons: &[Button]) {
    debug!("UI: Approve");

    // Setup output directory
    let out_dir = PathBuf::from("../target/ui");
    let _ = std::fs::create_dir_all(&out_dir);

    let mut i = 0;

    // Take initial screenshot
    let img = h.screenshot().await.unwrap();
    img.save(out_dir.join(format!("tx-{n}.{i}.png"))).unwrap();
    i += 1;

    for b in buttons {
        // Apply button press
        h.button(*b, Action::PressAndRelease).await.unwrap();

        // Wait a moment
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Screenshot after each button press
        let img = h.screenshot().await.unwrap();
        img.save(out_dir.join(format!("tx-{n}.{i}.png"))).unwrap();

        i += 1;
    }
}
