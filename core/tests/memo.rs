use ledger_mob_core::engine::{Engine, RING_SIZE};

use mc_core::slip10::Mnemonic;

mod helpers;
use helpers::*;

#[tokio::test(flavor = "multi_thread")]
async fn memo_sign() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    ledger_mob_tests::memo::hmac(e, mnemonic, RING_SIZE)
        .await
        .unwrap();

    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn memo_authenticated_sender() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    ledger_mob_tests::memo::authenticated_sender(e, || async {}, mnemonic)
        .await
        .unwrap();

    Ok(())
}
