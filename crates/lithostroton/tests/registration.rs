//! Operator-configured self-registration through the OAuth authorization page.
#![allow(clippy::unwrap_used)]

mod common;

use std::time::Duration;

use common::*;
use http::StatusCode;
use lithostroton::{Host, RateLimits, RegistrationTerms};

#[tokio::test]
async fn invitation_and_current_terms_are_required_before_account_creation() {
    let lab = Lab::with(|c| {
        c.registration = true;
        c.rate_limits = RateLimits::unlimited();
        c.registration_policy.require_token = true;
        c.registration_policy.minimum_password_length = 12;
        c.registration_policy.allowed_usernames = vec!["Bob".into(), "blocked".into()];
        c.registration_policy.banned_usernames = vec!["BLOCKED".into()];
        c.registration_policy.terms = Some(RegistrationTerms {
            version: "December".into(),
            url: "https://example.org/terms".parse().unwrap(),
        });
    })
    .await;
    let now = lab.clock.clock().now();
    let invitation = lab
        .host
        .issue_registration_token(1, now + Duration::from_secs(60));
    let client = lab.register_web().await;
    let mut b = lab.browser();
    let r = b
        .get(
            &AuthParams::new(&client, "NEW", &Pkce::new())
                .set("prompt", "create")
                .url(),
        )
        .await;
    let page = b.get(&r.location()).await;
    assert!(page.body.contains("https://example.org/terms"));
    let csrf = page.hidden("csrf");
    let next = page.hidden("next");
    let version = page.hidden("terms_version");
    let fields = |username, password, token, accepted, version| {
        [
            ("csrf", csrf.as_str()),
            ("next", next.as_str()),
            ("username", username),
            ("password", password),
            ("password2", password),
            ("registration_token", token),
            ("accept_terms", accepted),
            ("terms_version", version),
        ]
    };
    for (name, pass, token, accepted, terms, expected) in [
        (
            "bob",
            "🔑🔑🔑🔑",
            invitation.as_str(),
            "yes",
            version.as_str(),
            "at least 12",
        ),
        (
            "blocked",
            PASSWORD,
            &invitation,
            "yes",
            &version,
            "cannot be registered",
        ),
        (
            "nobody",
            PASSWORD,
            &invitation,
            "yes",
            &version,
            "cannot be registered",
        ),
        (
            "bob",
            PASSWORD,
            &invitation,
            "",
            &version,
            "accept the current",
        ),
        (
            "bob",
            PASSWORD,
            &invitation,
            "yes",
            "November",
            "accept the current",
        ),
        ("bob", PASSWORD, "", "yes", &version, "invitation"),
    ] {
        let r = b
            .post("register", &fields(name, pass, token, accepted, terms))
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert!(r.body.contains(expected));
        assert!(
            lab.host
                .check_password("bob", PASSWORD)
                .await
                .unwrap()
                .is_none()
        );
    }
    let r = b
        .post(
            "register",
            &fields("bob", PASSWORD, &invitation, "yes", &version),
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let consent = b.get(&r.location()).await;
    assert!(consent.body.contains("@bob:example.org"));
    assert_eq!(
        lab.host.accepted_terms("@bob:example.org"),
        Some((version, now))
    );
}

#[tokio::test]
async fn account_password_change_respects_the_configured_minimum() {
    let lab = Lab::with(|c| c.registration_policy.minimum_password_length = 16).await;
    let mut b = lab.browser();
    assert_eq!(
        b.login("login", "alice", PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
    let page = b.get("account/password").await;
    assert!(page.body.contains("Use at least 16 characters."));
    let action = format!("action=\"{PREFIX}/account/password\"");
    let csrf = hidden_in(page.body.split(&action).nth(1).unwrap(), "csrf").unwrap();
    let r = b
        .post(
            "account/password",
            &[
                ("csrf", &csrf),
                ("current", PASSWORD),
                ("new", "short-secret"),
                ("new2", "short-secret"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("at least 16 characters"));
    assert!(
        lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn required_mail_is_checked_when_self_registration_is_enabled() {
    use lithostroton::{Clock, Config, Embedded, MemoryStore, testing::MemoryHost};
    use std::sync::Arc;
    let mut cfg = Config::new(ISSUER.parse().unwrap(), "example.org");
    cfg.registration_policy.require_email = true;
    let host = Arc::new(MemoryHost::new("example.org", Clock::system()));
    let store = Arc::new(MemoryStore::new());
    let closed = Embedded::start(cfg.clone(), host.clone(), store.clone())
        .await
        .unwrap();
    closed.shutdown().await;
    cfg.registration = true;
    let Err(err) = Embedded::start(cfg, host, store).await else {
        panic!("missing mail transport accepted")
    };
    assert!(err.to_string().contains("AccountEmail"));
}

#[tokio::test]
async fn a_username_is_explained_beforehand_and_taken_in_lowercase() {
    let lab = Lab::with(|c| c.registration = true).await;
    let mut b = lab.browser();
    let form = b.get("register?next=account").await;
    // the browser itself refuses what cannot be a username, which keeps the passwords
    let rule = "Use only the letters a to z, digits and . _ = - / +, without spaces.";
    assert!(
        form.body
            .contains(&format!("<p class=\"note\" id=\"username-rule\">{rule}")),
        "{}",
        form.body
    );
    assert!(
        form.body.contains(&format!(
            "pattern=\"\\s*@?[A-Za-z0-9._=\\-\\/+]+(:.*)?\\s*\" title=\"{rule}"
        )),
        "{}",
        form.body
    );
    let r = b
        .submit(
            &form,
            "register",
            "username",
            &[
                ("username", "Anna.Smith "),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = b.get(&r.location()).await;
    assert!(
        page.body.contains("@anna.smith:example.org"),
        "{}",
        page.body
    );
}
