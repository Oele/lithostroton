//! What happens when the store fails: the page says only that something went wrong and the log
//! says why, and what runs in the background goes on.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering::SeqCst},
    },
    thread::ThreadId,
    time::{Duration, SystemTime},
};

use async_trait::async_trait;
use axum::Router;
use common::*;
use http::StatusCode;
use lithostroton::{
    Config, Embedded, MemoryStore, Store, StoreError,
    testing::{ManualClock, MemoryHost},
};

/// A store of which one call fails: the one that finds the count at zero. Its second purge
/// panics.
struct Failing {
    inner: Arc<MemoryStore>,
    calls_left: AtomicI64,
    purges: AtomicUsize,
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
    async fn purge_expired(&self) -> Result<(), StoreError> {
        let before = self.purges.fetch_add(1, SeqCst);
        assert_ne!(before, 1, "the second purge");
        self.inner.purge_expired().await
    }
}

/// The log of one thread: a test's runtime and what it runs are on the thread of that test.
#[derive(Clone)]
struct Log(Arc<Mutex<Vec<u8>>>, ThreadId);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if std::thread::current().id() == self.1 {
            self.0.lock().unwrap().extend_from_slice(buf);
        }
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
        purges: AtomicUsize::new(0),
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
    let log = Log(Arc::default(), std::thread::current().id());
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
    browser.sign_app_in(&client, "DEVICE0").await;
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
            if r.status == StatusCode::OK {
                // the list of sessions, without the name of an app
                assert_eq!(page, "account/sessions", "{call}");
                assert!(!r.body.contains("Signed in through"), "{}", r.body);
            } else {
                assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{page} {call}");
            }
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

    // the sign-in page works without the name of the app that asks for it
    let mut browser = lab.browser();
    let login = browser.get(&authorize).await.location();
    let named = browser.get(&login).await;
    assert!(named.body.contains("Test Client"), "{}", named.body);
    log.take();
    for call in 0..2 {
        store.calls_left.store(call, SeqCst);
        let r = browser.get(&login).await;
        store.calls_left.store(-1, SeqCst);
        assert_eq!(r.status, StatusCode::OK, "{call}");
        assert!(!r.body.contains("Test Client"), "{}", r.body);
        let said = log.take();
        assert_eq!(said.matches("the disk is full").count(), 1, "{said}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_store_that_panics_does_not_end_the_cleaning_up() {
    let (_lab, store) = lab().await;
    tokio::time::sleep(Duration::from_secs(1000)).await;
    assert_eq!(store.purges.load(SeqCst), 4);
}
