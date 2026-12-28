//! When the store fails behind a page, the page says only that something went wrong, and the
//! log says why. One test, so that the log subscriber is the global one and sees every event.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, Ordering::SeqCst},
    },
    time::SystemTime,
};

use async_trait::async_trait;
use axum::Router;
use common::*;
use http::StatusCode;
use lithostroton::{
    Config, Embedded, MemoryStore, Store, StoreError,
    testing::{ManualClock, MemoryHost},
};

/// A store of which one call fails: the one that finds the count at zero.
struct Failing {
    inner: Arc<MemoryStore>,
    calls_left: AtomicI64,
}

impl Failing {
    fn call(&self) -> Result<(), StoreError> {
        if self.calls_left.fetch_sub(1, SeqCst) == 0 {
            return Err(StoreError("the disk is full".into()));
        }
        Ok(())
    }
}

#[async_trait]
impl Store for Failing {
    async fn insert(
        &self,
        kind: &str,
        key: &str,
        value: &[u8],
        expires_at: Option<SystemTime>,
    ) -> Result<bool, StoreError> {
        self.call()?;
        self.inner.insert(kind, key, value, expires_at).await
    }
    async fn get(&self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.call()?;
        self.inner.get(kind, key).await
    }
    async fn replace(
        &self,
        kind: &str,
        key: &str,
        expected: &[u8],
        value: &[u8],
        expires_at: Option<SystemTime>,
    ) -> Result<bool, StoreError> {
        self.call()?;
        (self.inner)
            .replace(kind, key, expected, value, expires_at)
            .await
    }
    async fn take(&self, kind: &str, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        self.call()?;
        self.inner.take(kind, key).await
    }
    async fn delete(&self, kind: &str, key: &str) -> Result<(), StoreError> {
        self.call()?;
        self.inner.delete(kind, key).await
    }
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

async fn lab() -> (Lab, Arc<Failing>) {
    let clock = ManualClock::new();
    let host = Arc::new(MemoryHost::new("example.org", clock.clock()));
    let alice = host.add_user("alice", PASSWORD);
    let store = Arc::new(MemoryStore::with_clock(clock.clock()));
    let failing = Arc::new(Failing {
        inner: store.clone(),
        calls_left: AtomicI64::new(-1),
    });
    let mut config = Config::new(ISSUER.parse().unwrap(), "example.org");
    config.clock = clock.clock();
    config.rate_limits = lithostroton::RateLimits::unlimited();
    let embedded = Embedded::start(config, host.clone(), failing.clone())
        .await
        .unwrap();
    let app = Router::new()
        .nest(PREFIX, embedded.router())
        .merge(embedded.client_router());
    let lab = Lab {
        app,
        host,
        store,
        clock,
        embedded,
        alice,
    };
    (lab, failing)
}

#[tokio::test]
async fn the_log_says_why_a_page_could_not_be_made() {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let (lab, store) = lab().await;
    let client = lab.register_web().await;
    let authorize = AuthParams::new(&client, "DEVICE1", &Pkce::new()).url();
    let grant = lab
        .post_form(
            "oauth2/device",
            &[("client_id", &client), ("scope", &scope("DEVICE2"))],
        )
        .await
        .json();
    let link = format!("link?code={}", grant["user_code"].as_str().unwrap());
    let mut browser = lab.browser();
    browser.login("login", "alice", PASSWORD).await;
    let consent = browser.get(&authorize).await.location();
    log.take();

    for page in [&authorize, &consent, &link, "account/", "account/sessions"] {
        let mut failed = 0;
        for call in 0.. {
            store.calls_left.store(call, SeqCst);
            let r = browser.get(page).await;
            let reached = store.calls_left.swap(-1, SeqCst) < 0;
            let said = log.take();
            if !reached {
                assert!(r.status.as_u16() < 400, "{page}: {} {}", r.status, r.body);
                assert_eq!(said, "", "{page}");
                break;
            }
            assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{page} {call}");
            assert!(!r.body.contains("disk"), "{}", r.body);
            assert_eq!(
                said.matches("the disk is full").count(),
                1,
                "{page}: {said}"
            );
            failed += 1;
        }
        assert!(failed > 0, "{page} does not ask the store");
    }
}
