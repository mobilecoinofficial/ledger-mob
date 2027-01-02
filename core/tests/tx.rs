use mc_core::slip10::Mnemonic;

use ledger_mob_core::engine::{Engine, TotalKind};
use ledger_mob_tests::transaction::{
    blind_message_length_retry, blind_signing_retry, refuses_pending_approval, retry_after_timeout,
    test, test_change_only, test_with_memos, TRANSACTIONS,
};

mod helpers;
use helpers::*;
use simplelog::{ColorChoice, TerminalMode};

#[tokio::test(flavor = "multi_thread")]
async fn tx1() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[0].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    // Block version 2 transactions have no summary, requiring blind signing
    e.enable_blind_signing();

    test(e.clone(), || approve_tx(&e), &TRANSACTIONS[0])
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx2() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[1].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    // Block version 2 transactions have no summary, requiring blind signing
    e.enable_blind_signing();

    test(e.clone(), || approve_tx(&e), &TRANSACTIONS[1])
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx3() -> anyhow::Result<()> {
    let _ = simplelog::TermLogger::init(
        log::LevelFilter::Debug,
        Default::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[2].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test(e.clone(), || approve_tx(&e), &TRANSACTIONS[2])
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx4() -> anyhow::Result<()> {
    let _ = simplelog::TermLogger::init(
        log::LevelFilter::Debug,
        Default::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[3].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test(e.clone(), || approve_tx(&e), &TRANSACTIONS[3])
        .await
        .unwrap();

    Ok(())
}

/// Change only transaction, consolidating inputs to our change address
#[tokio::test(flavor = "multi_thread")]
async fn tx5() -> anyhow::Result<()> {
    let _ = simplelog::TermLogger::init(
        log::LevelFilter::Debug,
        Default::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[4].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test(e.clone(), || approve_tx(&e), &TRANSACTIONS[4])
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx3_memos() -> anyhow::Result<()> {
    let _ = simplelog::TermLogger::init(
        log::LevelFilter::Debug,
        Default::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[2].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test_with_memos(
        e.clone(),
        || unlock(&e),
        || approve_tx(&e),
        &TRANSACTIONS[2],
    )
    .await
    .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx4_memos() -> anyhow::Result<()> {
    let _ = simplelog::TermLogger::init(
        log::LevelFilter::Debug,
        Default::default(),
        TerminalMode::Mixed,
        ColorChoice::Auto,
    );

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[3].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test_with_memos(
        e.clone(),
        || unlock(&e),
        || approve_tx(&e),
        &TRANSACTIONS[3],
    )
    .await
    .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx_init_refuses_pending_approval() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    // The pending transaction sets the message directly (blind signing)
    e.enable_blind_signing();

    refuses_pending_approval(e.clone(), || approve_tx(&e))
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx_blind_signing_retry() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    blind_signing_retry(
        e.clone(),
        || async { e.enable_blind_signing() },
        || approve_tx(&e),
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn tx_blind_message_length_retry() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.enable_blind_signing();

    blind_message_length_retry(e.clone(), || approve_tx(&e)).await
}

/// Disabling blind signing must not cancel a pending summary transaction
#[tokio::test(flavor = "multi_thread")]
async fn tx_summary_unaffected_by_blind_signing_disable() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[2].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();
    e.enable_blind_signing();

    test(
        e.clone(),
        || async {
            e.disable_blind_signing();
            approve_tx(&e).await
        },
        &TRANSACTIONS[2],
    )
    .await
    .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn tx_retry_after_timeout() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(TRANSACTIONS[2].mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    retry_after_timeout(e.clone(), || approve_tx(&e), &TRANSACTIONS[2])
        .await
        .unwrap();

    Ok(())
}

/// A transaction that only pays our change address is accepted, with a
/// report that has no outputs and a total equal to the fee (MOB-2026-L1.3)
#[tokio::test(flavor = "multi_thread")]
async fn tx_change_only() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let v = &TRANSACTIONS[4];
    let mnemonic = Mnemonic::from_phrase(v.mnemonic)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    test_change_only(e.clone(), v).await.unwrap();

    let prefix = v.tx_req().tx_prefix;

    let engine = e.engine.lock().unwrap();
    let report = engine.report().expect("no report available");

    assert!(
        report.outputs.is_empty(),
        "unexpected outputs: {:?}",
        report.outputs
    );
    assert_eq!(
        &report.totals[..],
        &[(
            prefix.fee_token_id.into(),
            TotalKind::Ours,
            prefix.fee as i128
        )],
        "total is not the fee"
    );

    Ok(())
}
