use log::info;

use mc_core::slip10::Mnemonic;

use ledger_mob_tests::memo;
use ledger_sim::*;

mod helpers;
use helpers::{approve_wallet_sync, setup};

const MNEMONIC: &str = "duck deal pretty pen thunder economy wide common goose fit engine main aisle curtain choose cube claim snake enroll detect brief history float unit";

#[tokio::test(flavor = "multi_thread")]
async fn memo_hmac() -> anyhow::Result<()> {
    // Generate mnemonic
    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run memo signing test
    memo::hmac(t, || approve_wallet_sync(&s), mnemonic, 11).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_requires_approval() -> anyhow::Result<()> {
    // Generate mnemonic
    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run memo approval test
    memo::requires_approval(t, || approve_wallet_sync(&s)).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_waits_for_approval() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, t) = setup(None).await;

    // Run memo approval wait test
    memo::waits_for_approval(t, || approve_wallet_sync(&s)).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_authenticated_sender() -> anyhow::Result<()> {
    // Generate mnemonic
    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");
    info!("using mnemonic: '{}'", mnemonic.phrase());

    // Setup simulator
    let (d, s, t) = setup(Some(format!("hex:{}", hex::encode(seed)))).await;

    // Run authenticated sender memo signing test
    memo::authenticated_sender(t, || approve_wallet_sync(&s), mnemonic).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_approval_wait_detects_reset() -> anyhow::Result<()> {
    // Setup simulator
    let (d, s, t) = setup(None).await;

    // Run memo approval reset test
    memo::approval_wait_detects_reset(t, || approve_wallet_sync(&s)).await?;

    // Exit simulator
    d.exit(s).await?;

    Ok(())
}
