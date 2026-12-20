use std::{path::PathBuf, time::Duration};

use log::{debug, info};

use mc_core::slip10::Mnemonic;

use ledger_lib::Device;
use ledger_mob_apdu::{
    state::TxState,
    tx::{TxComplete, TxInfo, TxInfoReq, TxInit},
};
use ledger_mob_tests::transaction::{
    refuses_pending_approval, retry_after_timeout, test, test_with_memos, TransactionExpectation,
    TRANSACTIONS,
};
use ledger_sim::*;

mod helpers;
use helpers::{approve_wallet_sync, setup};

async fn tx<'a>(v: &TransactionExpectation<'a>, n: usize) -> anyhow::Result<()> {
    // Generate mnemonic
    // NOTE TX MNEMONIC MUST MATCH OBJECT
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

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

    // Run pending approval test
    refuses_pending_approval(t, || approve_tx(&s, 10, BUTTONS_BLIND)).await?;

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

const BUTTONS_BLIND: &[Button] = &[
    // Right button to move to warning screen
    Button::Right,
    // Right button to move to hash screen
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
