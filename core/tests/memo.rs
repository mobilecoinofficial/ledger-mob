use std::{collections::VecDeque, time::Duration};

use async_trait::async_trait;
use ledger_proto::{ApduBase, ApduReq, ApduStatic};

use ledger_mob_core::{
    apdu::{prelude::AppInfoReq, tx::TxMemoSign},
    engine::{Engine, State, RING_SIZE},
};

use mc_core::slip10::Mnemonic;

mod helpers;
use helpers::*;

#[tokio::test(flavor = "multi_thread")]
async fn memo_sign() -> anyhow::Result<()> {
    let _ = simplelog::SimpleLogger::init(log::LevelFilter::Debug, Default::default());

    let mnemonic = Mnemonic::from_phrase(MNEMONIC)?;
    let seed = mnemonic.to_seed("");

    let e = TestEngine::new(Engine::new(TestDriver::new(seed)));

    e.unlock();

    ledger_mob_tests::memo::hmac(e, || async {}, mnemonic, RING_SIZE)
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

/// Fault injected into a request
#[derive(Copy, Clone, PartialEq)]
enum Fault {
    /// Refuse an app info request, as while the device is busy
    Busy,
    /// Execute a memo signing request, but lose the response
    LoseResponse,
}

/// [TestEngine] wrapper injecting faults into matching requests
struct FaultyEngine {
    e: TestEngine,
    faults: VecDeque<Fault>,
}

#[async_trait]
impl ledger_lib::Device for FaultyEngine {
    async fn request<'a, 'b, RESP: ApduBase<'b>>(
        &mut self,
        request: impl ApduReq<'a> + Send,
        buff: &'b mut [u8],
        timeout: Duration,
    ) -> Result<RESP, ledger_lib::Error> {
        let ins = request.header().ins;

        match self.faults.front() {
            Some(Fault::Busy) if ins == AppInfoReq::INS => {
                self.faults.pop_front();
                Err(ledger_lib::Error::UnknownStatus(0x69, 0x01))
            }
            Some(Fault::LoseResponse) if ins == TxMemoSign::INS => {
                self.faults.pop_front();
                self.e.request::<RESP>(request, buff, timeout).await?;
                Err(ledger_lib::Error::Timeout)
            }
            _ => self.e.request(request, buff, timeout).await,
        }
    }
}

/// Memo signing waits for approval, including while the device is busy (MOB-2026-M3)
#[tokio::test(flavor = "multi_thread")]
async fn memo_waits_for_approval() -> anyhow::Result<()> {
    let e = TestEngine::new(Engine::new(TestDriver::new([0u8; 64])));
    let t = FaultyEngine {
        e: e.clone(),
        faults: [Fault::Busy].into(),
    };

    ledger_mob_tests::memo::waits_for_approval(t, || unlock(&e)).await
}

/// A memo is not signed again where the response is lost (MOB-2026-M3)
#[tokio::test(flavor = "multi_thread")]
async fn memo_lost_response() -> anyhow::Result<()> {
    let e = TestEngine::new(Engine::new(TestDriver::new([0u8; 64])));
    e.unlock();
    let t = FaultyEngine {
        e: e.clone(),
        faults: [Fault::LoseResponse].into(),
    };

    let r = ledger_mob_tests::memo::waits_for_approval(t, || async {}).await;
    assert!(r.is_err());

    let state = e.engine.lock().unwrap().state();
    assert_eq!(state, State::BuildMemos(1));

    Ok(())
}

/// A memo waiting for approval is not signed in another transaction (MOB-2026-M3)
#[tokio::test(flavor = "multi_thread")]
async fn memo_approval_wait_detects_reset() -> anyhow::Result<()> {
    let e = TestEngine::new(Engine::new(TestDriver::new([0u8; 64])));

    ledger_mob_tests::memo::approval_wait_detects_reset(e.clone(), || unlock(&e)).await
}
