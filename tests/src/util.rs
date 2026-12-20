// Copyright (c) 2022-2026 The MobileCoin Foundation

//! Shared helpers for tests

use std::{future::Future, sync::Arc, time::Duration};

use async_trait::async_trait;
use tokio::sync::Mutex;

use ledger_lib::Device;
use ledger_proto::{ApduBase, ApduReq};

use ledger_mob_apdu::{
    state::TxState,
    tx::{TxInfo, TxInfoReq},
};

/// Clonable [Device] wrapper, allowing a test to observe the device state
/// while an operation is in progress on another handle.
pub struct Shared<T>(Arc<Mutex<T>>);

impl<T> Shared<T> {
    pub fn new(t: T) -> Self {
        Self(Arc::new(Mutex::new(t)))
    }

    /// Run the provided future with exclusive access to the device,
    /// blocking requests via other handles until this completes.
    ///
    /// This is used to drive approval UIs while another handle is polling
    /// the device, as the simulator can drop button presses that coincide
    /// with an APDU exchange.
    pub async fn exclusive<F: Future>(&self, f: F) -> F::Output {
        let _guard = self.0.lock().await;
        f.await
    }
}

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<T: Device + Send> Device for Shared<T> {
    async fn request<'a, 'b, RESP: ApduBase<'b>>(
        &mut self,
        request: impl ApduReq<'a> + Send,
        buff: &'b mut [u8],
        timeout: Duration,
    ) -> Result<RESP, ledger_lib::Error> {
        self.0.lock().await.request(request, buff, timeout).await
    }
}

/// Fetch the current device state
pub async fn state<T: Device>(t: &mut T) -> Result<TxState, ledger_lib::Error> {
    let mut buff = [0u8; 256];

    let r = t
        .request::<TxInfo>(TxInfoReq, &mut buff, Duration::from_secs(1))
        .await?;

    Ok(r.state)
}

/// Poll until the device enters the provided state, returning false if
/// this is not reached within `timeout`
pub async fn wait_state<T: Device>(t: &mut T, expected: TxState, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;

    while tokio::time::Instant::now() < deadline {
        if matches!(state(t).await, Ok(s) if s == expected) {
            return true;
        }

        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    false
}
