use ledger_mob_core::engine::{Engine, RING_SIZE};

use mc_core::slip10::Mnemonic;

mod helpers;
use helpers::*;

#[tokio::test(flavor = "multi_thread")]
async fn mlsag() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    // The ring signature test sets the message directly (blind signing)
    e.enable_blind_signing();

    ledger_mob_tests::mlsag::test(e.clone(), || approve_tx(&e), mnemonic, RING_SIZE)
        .await
        .unwrap();

    Ok(())
}
