//! Browser flows for a host that offers verified email and password recovery.
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use http::StatusCode;
use lithostroton::{Host, RateLimits};

const ADDRESS: &str = "Alice@example.org";

async fn lab_with_email() -> Lab {
    let lab = Lab::with(|config| config.rate_limits = RateLimits::unlimited()).await;
    lab.host.enable_account_email();
    lab
}

async fn signed_in(lab: &Lab) -> Browser<'_> {
    let mut browser = lab.browser();
    assert_eq!(
        browser.login("login", "alice", PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
    browser
}

fn csrf_for(page: &Resp, path: &str) -> String {
    let action = format!("action=\"{PREFIX}/{path}\"");
    hidden_in(page.body.split(&action).nth(1).unwrap(), "csrf").unwrap()
}

async fn email_action(
    browser: &mut Browser<'_>,
    action: &str,
    address: &str,
    code: &str,
    password: &str,
) -> Resp {
    let page = browser.get("account/email").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = csrf_for(&page, "account/email");
    browser
        .post(
            "account/email",
            &[
                ("csrf", &csrf),
                ("action", action),
                ("current", password),
                ("address", address),
                ("code", code),
            ],
        )
        .await
}

async fn recovery(browser: &mut Browser<'_>, fields: &[(&str, &str)]) -> Resp {
    let page = browser.get("recover").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let csrf = csrf_for(&page, "recover");
    let mut fields = fields.to_vec();
    fields.push(("csrf", &csrf));
    browser.post("recover", &fields).await
}

async fn add_address(lab: &Lab, browser: &mut Browser<'_>) {
    let r = email_action(browser, "send", ADDRESS, "", PASSWORD).await;
    assert!(
        r.status.is_success() || r.status.is_redirection(),
        "{}",
        r.body
    );
    let message = lab
        .host
        .take_email_code(ADDRESS)
        .expect("verification email");
    assert!(!message.page.contains(&message.code));
    assert_eq!(message.page, format!("{ISSUER}account/email"));
    let r = email_action(browser, "verify", ADDRESS, &message.code, PASSWORD).await;
    assert!(
        r.status.is_success() || r.status.is_redirection(),
        "{}",
        r.body
    );
    assert!(browser.get("account/email").await.body.contains(ADDRESS));
}

#[tokio::test]
async fn verified_mailbox_signs_in_and_recovers_the_account() {
    let lab = lab_with_email().await;
    let client = lab.register_web().await;
    let device = lab.sign_in(&client, "PHONE").await;
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    let mut other = lab.browser();
    assert_eq!(
        other.login("login", ADDRESS, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );

    let mut guest = lab.browser();
    let unknown = recovery(
        &mut guest,
        &[("action", "request"), ("address", "unknown@example.org")],
    )
    .await;
    let known = recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    assert_eq!(known.status, unknown.status);
    assert_eq!(known.body, unknown.body);
    assert!(lab.host.take_email_code("unknown@example.org").is_none());
    let message = lab.host.take_email_code(ADDRESS).expect("recovery email");
    assert_eq!(message.page, format!("{ISSUER}recover"));
    assert!(!known.body.contains(&message.code));
    let fields = [
        ("action", "reset"),
        ("code", message.code.as_str()),
        ("new", "replacement password"),
        ("new2", "replacement password"),
    ];
    let r = recovery(&mut guest, &fields).await;
    assert!(
        r.status.is_success() || r.status.is_redirection(),
        "{}",
        r.body
    );
    assert!(
        !lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        lab.host
            .check_password("alice", "replacement password")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        lab.host
            .whoami(device["access_token"].as_str().unwrap())
            .is_none()
    );
    assert_eq!(account.get("account/").await.status, StatusCode::SEE_OTHER);
    assert_eq!(other.get("account/").await.status, StatusCode::SEE_OTHER);
    let r = recovery(&mut guest, &fields).await;
    assert!(r.status.is_client_error(), "{}", r.body);
}

#[tokio::test]
async fn removed_email_loses_sign_in_and_pending_recovery() {
    let lab = lab_with_email().await;
    let mut b = signed_in(&lab).await;
    add_address(&lab, &mut b).await;
    let mut guest = lab.browser();
    recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    let message = lab.host.take_email_code(ADDRESS).unwrap();
    let r = email_action(&mut b, "remove", ADDRESS, "", "wrong").await;
    assert!(r.status.is_client_error());
    assert_eq!(
        guest.login("login", ADDRESS, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
    email_action(&mut b, "remove", ADDRESS, "", PASSWORD).await;
    assert!(
        guest
            .login("login", ADDRESS, PASSWORD)
            .await
            .status
            .is_client_error()
    );
    let r = recovery(
        &mut guest,
        &[
            ("action", "reset"),
            ("code", &message.code),
            ("new", "different password"),
            ("new2", "different password"),
        ],
    )
    .await;
    assert!(r.status.is_client_error());
    assert!(
        lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(b.get("account/").await.status, StatusCode::OK);
}

#[tokio::test]
async fn verification_needs_reauthentication_and_expires() {
    let lab = lab_with_email().await;
    let mut browser = signed_in(&lab).await;
    let refused = email_action(&mut browser, "send", ADDRESS, "", "wrong").await;
    assert!(refused.status.is_client_error());
    assert!(lab.host.take_email_code(ADDRESS).is_none());
    email_action(&mut browser, "send", ADDRESS, "", PASSWORD).await;
    let code = lab.host.take_email_code(ADDRESS).unwrap();
    assert!(
        lab.browser()
            .login("login", ADDRESS, PASSWORD)
            .await
            .status
            .is_client_error()
    );
    lab.clock.advance(std::time::Duration::from_secs(24 * 3600));
    // Sign in again in case a host configures shorter browser sessions.
    let mut browser = signed_in(&lab).await;
    let r = email_action(&mut browser, "verify", ADDRESS, &code.code, PASSWORD).await;
    assert!(r.status.is_client_error());
    assert!(
        lab.browser()
            .login("login", ADDRESS, PASSWORD)
            .await
            .status
            .is_client_error()
    );
}

#[tokio::test]
async fn hosts_without_email_keep_password_login_and_hide_recovery() {
    let lab = Lab::new().await;
    assert!(!lab.get("login").await.body.contains("/recover"));
    assert_eq!(lab.get("recover").await.status, StatusCode::NOT_FOUND);
    let mut browser = signed_in(&lab).await;
    assert!(
        !browser
            .get("account/")
            .await
            .body
            .contains("/account/email")
    );
    assert_eq!(
        browser.get("account/email").await.status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn username_and_verified_email_share_the_accounts_password_limit() {
    use lithostroton::RateLimit;
    use std::time::Duration;

    let lab = Lab::with(|config| {
        config.rate_limits = RateLimits::unlimited();
        config.rate_limits.password_per_user = RateLimit::new(3, Duration::from_secs(10));
    })
    .await;
    lab.host.enable_account_email();
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    lab.clock.advance(Duration::from_secs(31));

    let mut guest = lab.browser();
    for identifier in [ADDRESS, "alice", "@alice:example.org"] {
        assert_eq!(
            guest
                .login("login", identifier, "wrong password")
                .await
                .status,
            StatusCode::BAD_REQUEST,
        );
    }
    assert_eq!(
        guest.login("login", ADDRESS, PASSWORD).await.status,
        StatusCode::TOO_MANY_REQUESTS,
    );
    lab.clock.advance(Duration::from_secs(10));
    assert_eq!(
        guest.login("login", ADDRESS, PASSWORD).await.status,
        StatusCode::SEE_OTHER,
    );
}

#[tokio::test]
async fn withdrawing_email_support_expires_versioned_browser_sessions_and_grants() {
    let lab = lab_with_email().await;
    let client = lab.register_web().await;
    let pkce = Pkce::new();
    let mut browser = signed_in(&lab).await;
    let code = browser
        .authorize_and_allow(&AuthParams::new(&client, "DEVICE", &pkce))
        .await;
    lab.host.disable_account_email();
    assert_eq!(browser.get("account/").await.status, StatusCode::SEE_OTHER);
    let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    assert_eq!(
        browser.login("login", "alice", PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
}
