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

fn reset_with(code: &str) -> [(&str, &str); 4] {
    [
        ("action", "reset"),
        ("code", code),
        ("new", "replacement password"),
        ("new2", "replacement password"),
    ]
}

async fn add_address(lab: &Lab, browser: &mut Browser<'_>) {
    add(lab, browser, ADDRESS).await;
}

async fn add(lab: &Lab, browser: &mut Browser<'_>, address: &str) {
    let r = email_action(browser, "send", address, "", PASSWORD).await;
    assert!(
        r.status.is_success() || r.status.is_redirection(),
        "{}",
        r.body
    );
    let message = lab
        .host
        .take_email_code(address)
        .expect("verification email");
    assert!(!message.page.contains(&message.code));
    assert_eq!(message.page, format!("{ISSUER}account/email"));
    let r = email_action(browser, "verify", address, &message.code, PASSWORD).await;
    assert!(
        r.status.is_success() || r.status.is_redirection(),
        "{}",
        r.body
    );
    assert!(
        browser
            .get("account/email")
            .await
            .body
            .contains(&html(address))
    );
}

/// `s` as the pages write it in HTML.
fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('\'', "&#39;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The mail may be on a telephone and the form on another device.
#[tokio::test]
async fn an_email_code_can_be_typed_over() {
    let lab = lab_with_email().await;
    let mut account = signed_in(&lab).await;
    email_action(&mut account, "send", ADDRESS, "", PASSWORD).await;
    let code = lab.host.take_email_code(ADDRESS).unwrap().code;
    let groups: Vec<&str> = code.split('-').collect();
    assert_eq!(groups.len(), 4, "{code}");
    assert!(
        groups
            .iter()
            .all(|g| g.len() == 4 && g.bytes().all(|b| b.is_ascii_uppercase())),
        "{code}"
    );
    // a letter less, or another one, is another code
    let last = if code.ends_with('B') { "C" } else { "B" };
    for wrong in [&code[..18], &format!("{}{last}", &code[..18])] {
        let r = email_action(&mut account, "verify", ADDRESS, wrong, PASSWORD).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    let typed = format!(" {} ", code.replace('-', " ").to_lowercase());
    let r = email_action(&mut account, "verify", ADDRESS, &typed, PASSWORD).await;
    assert!(r.status.is_success() || r.status.is_redirection());

    let mut guest = lab.browser();
    recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    let code = lab.host.take_email_code(ADDRESS).unwrap().code;
    let typed = code.replace('-', "").to_lowercase();
    let r = recovery(&mut guest, &reset_with(&typed)).await;
    assert!(r.status.is_success() || r.status.is_redirection());
    let password = lab.host.check_password("alice", "replacement password");
    assert!(password.await.unwrap().is_some());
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
    const UNKNOWN: &str = "unknown@example.org";
    let unknown = recovery(&mut guest, &[("action", "request"), ("address", UNKNOWN)]).await;
    let known = recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    assert_eq!(known.status, unknown.status);
    // the same page, but for the address the user typed, which it shows back
    assert!(known.body.contains(ADDRESS) && unknown.body.contains(UNKNOWN));
    assert_eq!(
        known.body.replace(ADDRESS, "X"),
        unknown.body.replace(UNKNOWN, "X")
    );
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
    assert!(!r.body.contains("External sign-in"), "no linked identities");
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

/// An address that HTML must escape, and how the pages write it.
const QUOTED: &str = "o'brien&co@example.org";
const QUOTED_HTML: &str = "o&#39;brien&amp;co@example.org";

#[tokio::test]
async fn the_verify_step_holds_the_address_the_code_went_to() {
    let lab = lab_with_email().await;
    let mut b = signed_in(&lab).await;
    let page = b.get("account/email").await;
    let sent = b
        .submit(
            &page,
            "account/email",
            "value=\"send\"",
            &[("address", QUOTED), ("current", PASSWORD)],
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert!(
        sent.body.contains(&format!(
            "Check the inbox of <strong>{QUOTED_HTML}</strong>"
        )),
        "{}",
        sent.body
    );
    assert!(sent.body.contains(&format!("value=\"{QUOTED_HTML}\"")));
    assert!(!sent.body.contains("o'brien"), "{}", sent.body);
    let code = lab
        .host
        .take_email_code(QUOTED)
        .expect("verification email");
    // nothing to type but the code and the password: the form holds the address
    let r = b
        .submit(
            &sent,
            "account/email",
            "value=\"verify\"",
            &[("code", &code.code), ("current", PASSWORD)],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = b.get("account/email").await;
    assert!(
        page.body
            .contains(&format!("<option>{QUOTED_HTML}</option>"))
    );
    let mail = lab.host.account_email().expect("email");
    assert_eq!(
        mail.verified_user(QUOTED).await.unwrap().as_deref(),
        Some(lab.alice.as_str())
    );
    // the verify step still takes the password
    let page = b.get("account/email").await;
    let sent = b
        .submit(
            &page,
            "account/email",
            "value=\"send\"",
            &[("address", "second@example.org"), ("current", PASSWORD)],
        )
        .await;
    let code = lab.host.take_email_code("second@example.org").unwrap();
    let r = b
        .submit(
            &sent,
            "account/email",
            "value=\"verify\"",
            &[("code", &code.code)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        mail.verified_user("second@example.org")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn the_recovery_code_step_needs_only_the_code_and_shows_the_address() {
    let lab = lab_with_email().await;
    let mut account = signed_in(&lab).await;
    add(&lab, &mut account, QUOTED).await;
    let mut guest = lab.browser();
    let page = guest.get("recover").await;
    let sent = guest
        .submit(
            &page,
            "recover",
            "value=\"request\"",
            &[("address", QUOTED)],
        )
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert!(
        sent.body.contains(&format!(
            "If <strong>{QUOTED_HTML}</strong> can recover an account"
        )),
        "{}",
        sent.body
    );
    assert!(!sent.body.contains("o'brien"), "{}", sent.body);
    assert!(lab.host.take_email_code(QUOTED).is_some());
    // another code, without typing the address again
    let again = guest
        .submit(&sent, "recover", "value=\"request\"", &[])
        .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    let code = lab.host.take_email_code(QUOTED).expect("recovery email");
    let r = guest
        .submit(
            &again,
            "recover",
            "value=\"reset\"",
            &[
                ("code", &code.code),
                ("new", "replacement password"),
                ("new2", "replacement password"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        lab.host
            .check_password("alice", "replacement password")
            .await
            .unwrap()
            .is_some()
    );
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
async fn verified_emails_share_a_password_limit_that_does_not_tell_their_owner() {
    use lithostroton::RateLimit;
    use std::time::Duration;

    const SECOND: &str = "second@example.org";
    const UNKNOWN: &str = "nobody@example.org";
    let lab = Lab::with(|config| {
        config.rate_limits = RateLimits::unlimited();
        config.rate_limits.password_per_user = RateLimit::new(3, Duration::from_secs(10));
    })
    .await;
    lab.host.enable_account_email();
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    lab.clock.advance(Duration::from_secs(31));
    add(&lab, &mut account, SECOND).await;
    lab.clock.advance(Duration::from_secs(31));
    let mut guest = lab.browser();
    // A wrong password by email reads the same for an address of alice and an unknown one.
    let same = |r: &Resp, typed: &str, other: &Resp, other_typed: &str| {
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
        assert_eq!(
            r.body.replace(typed, "X"),
            other.body.replace(other_typed, "X")
        );
    };

    // Exhausting alice's username limit shows nothing about her addresses.
    for identifier in ["alice", "@alice:example.org", "alice"] {
        let r = guest.login("login", identifier, "wrong password").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    let r = guest.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    let known = guest.login("login", ADDRESS, "wrong password").await;
    let unknown = guest.login("login", UNKNOWN, "wrong password").await;
    same(&known, ADDRESS, &unknown, UNKNOWN);
    let r = lab.browser().login("login", ADDRESS, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    lab.clock.advance(Duration::from_secs(31));

    let counted = lab.host.wrong_passwords(&lab.alice);
    // All of alice's addresses share one limit. Over it, even the right password is answered
    // as a wrong one, as for an unknown address over its own.
    for identifier in [ADDRESS, SECOND, ADDRESS] {
        let r = guest.login("login", identifier, "wrong password").await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    for _ in 0..3 {
        guest.login("login", UNKNOWN, "wrong password").await;
    }
    let unknown = guest.login("login", UNKNOWN, "wrong password").await;
    for identifier in [ADDRESS, SECOND] {
        let r = guest.login("login", identifier, PASSWORD).await;
        same(&r, identifier, &unknown, UNKNOWN);
    }
    // They do not reach the account, which a host may block after a number of wrong passwords.
    assert_eq!(lab.host.wrong_passwords(&lab.alice), counted + 3);
    // and the username's limit is untouched by them
    let r = guest.login("login", "alice", "wrong password").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = lab.browser().login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    lab.clock.advance(Duration::from_secs(10));
    let r = lab.browser().login("login", SECOND, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn mail_limits_hold_per_recipient_and_flow() {
    use lithostroton::RateLimit;
    use std::time::Duration;

    const OTHER: &str = "other@example.org";
    let lab = Lab::with_host(
        |config| {
            config.registration = true;
            config.registration_policy.require_email = true;
            config.rate_limits = RateLimits::unlimited();
            config.rate_limits.mail_per_recipient = RateLimit::new(3, Duration::from_secs(300));
        },
        |host| host.enable_account_email(),
    )
    .await;
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    let mut guest = lab.browser();
    let request = [("action", "request"), ("address", ADDRESS)];
    let first = recovery(&mut guest, &request).await;
    assert!(lab.host.take_email_code(ADDRESS).is_some());
    for _ in 0..2 {
        recovery(&mut guest, &request).await;
        assert!(lab.host.take_email_code(ADDRESS).is_some());
    }
    // over the limit, the answer is the same and no mail goes out
    let over = recovery(&mut guest, &request).await;
    assert_eq!((over.status, &over.body), (first.status, &first.body));
    assert!(lab.host.take_email_code(ADDRESS).is_none());

    // Recovery requests anyone can make do not hold up other mail to the same address.
    for _ in 0..5 {
        recovery(&mut guest, &[("action", "request"), ("address", OTHER)]).await;
    }
    for _ in 0..3 {
        let r = email_action(&mut account, "send", OTHER, "", PASSWORD).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(lab.host.take_email_code(OTHER).is_some());
    }
    let r = email_action(&mut account, "send", OTHER, "", PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(lab.host.take_email_code(OTHER).is_none());
    let mut newcomer = lab.browser();
    let page = newcomer.get("register").await;
    let r = newcomer
        .post(
            "register/email",
            &[
                ("csrf", &csrf_for(&page, "register/email")),
                ("email", OTHER),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(lab.host.take_email_code(OTHER).is_some());
}

#[tokio::test]
async fn mail_limit_per_client_address_covers_every_flow() {
    use lithostroton::RateLimit;
    use std::time::Duration;

    let lab = Lab::with(|config| {
        config.rate_limits = RateLimits::unlimited();
        config.rate_limits.mail_per_ip = RateLimit::new(3, Duration::from_secs(60));
    })
    .await;
    lab.host.enable_account_email();
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    let mut guest = lab.browser();
    let request = [("action", "request"), ("address", ADDRESS)];
    let first = recovery(&mut guest, &request).await;
    assert!(lab.host.take_email_code(ADDRESS).is_some());
    let r = email_action(&mut account, "send", "a@example.org", "", PASSWORD).await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(lab.host.take_email_code("a@example.org").is_some());
    // the fourth mail from this client address, whatever the recipient or the flow
    let r = email_action(&mut account, "send", "b@example.org", "", PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(lab.host.take_email_code("b@example.org").is_none());
    let over = recovery(&mut guest, &request).await;
    assert_eq!((over.status, &over.body), (first.status, &first.body));
    assert!(lab.host.take_email_code(ADDRESS).is_none());
    let mut elsewhere = lab.browser();
    elsewhere.ip = "198.51.100.20".into();
    recovery(&mut elsewhere, &request).await;
    assert!(lab.host.take_email_code(ADDRESS).is_some());
    lab.clock.advance(Duration::from_secs(60));
    recovery(&mut guest, &request).await;
    assert!(lab.host.take_email_code(ADDRESS).is_some());
}

#[tokio::test]
async fn recovery_codes_are_limited_per_client_address() {
    use lithostroton::RateLimit;
    use std::time::Duration;

    let lab = Lab::with(|config| {
        config.rate_limits = RateLimits::unlimited();
        config.rate_limits.password_per_address = RateLimit::new(3, Duration::from_secs(60));
    })
    .await;
    lab.host.enable_account_email();
    let mut account = lab.browser();
    account.ip = "198.51.100.30".into();
    account.login("login", "alice", PASSWORD).await;
    add_address(&lab, &mut account).await;
    let mut guest = lab.browser();
    recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    let code = lab.host.take_email_code(ADDRESS).unwrap().code;
    for _ in 0..3 {
        let r = recovery(&mut guest, &reset_with("BBBB-BBBB-BBBB-BBBB")).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    let fields = reset_with(&code);
    let r = recovery(&mut guest, &fields).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert!(
        lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    lab.clock.advance(Duration::from_secs(60));
    let r = recovery(&mut guest, &fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn codes_work_only_for_their_user_and_purpose() {
    const OTHER: &str = "other@example.org";
    let lab = lab_with_email().await;
    lab.host.add_user("bob", PASSWORD);
    let mut alice = signed_in(&lab).await;
    add_address(&lab, &mut alice).await;
    let mut bob = lab.browser();
    assert_eq!(
        bob.login("login", "bob", PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );

    // A code sent for alice does not verify the address for bob.
    email_action(&mut alice, "send", OTHER, "", PASSWORD).await;
    let for_alice = lab.host.take_email_code(OTHER).unwrap().code;
    let r = email_action(&mut bob, "verify", OTHER, &for_alice, PASSWORD).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(!bob.get("account/email").await.body.contains(OTHER));

    // A verification code does not reset a password.
    let mut guest = lab.browser();
    let r = recovery(&mut guest, &reset_with(&for_alice)).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    // and survives the attempt, for alice
    let r = email_action(&mut alice, "verify", OTHER, &for_alice, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    // A reset code does not verify an address, for its owner or anyone else.
    recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    let reset = lab.host.take_email_code(ADDRESS).unwrap().code;
    let r = email_action(&mut alice, "verify", "third@example.org", &reset, PASSWORD).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    for address in ["third@example.org", ADDRESS] {
        let r = email_action(&mut bob, "verify", address, &reset, PASSWORD).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    }
    let page = bob.get("account/email").await;
    assert!(page.body.contains("You have no verified email addresses."));
    let page = alice.get("account/email").await;
    assert!(!page.body.contains("third@example.org"));
    let r = recovery(&mut guest, &reset_with(&reset)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn recovery_shows_the_external_accounts_that_can_still_sign_in() {
    use lithostroton::{ExternalIdentities, VerifiedIdentity};

    let lab = lab_with_email().await;
    lab.host.enable_external_identities();
    let mut account = signed_in(&lab).await;
    add_address(&lab, &mut account).await;
    // linked by someone who knew the old password
    let revision = lab
        .host
        .account_revision(&lab.alice)
        .await
        .unwrap()
        .unwrap();
    let identity = VerifiedIdentity {
        issuer: "https://id.example.com".into(),
        subject: "subject-of-the-intruder".into(),
        preferred_username: None,
        name: None,
        verified_email: None,
    };
    assert!(
        lab.host
            .link(&lab.alice, &identity, &revision)
            .await
            .unwrap()
    );
    let mut guest = lab.browser();
    recovery(&mut guest, &[("action", "request"), ("address", ADDRESS)]).await;
    let code = lab.host.take_email_code(ADDRESS).unwrap().code;
    let r = recovery(
        &mut guest,
        &[
            ("action", "reset"),
            ("code", &code),
            ("new", "replacement password"),
            ("new2", "replacement password"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("https://id.example.com"), "{}", r.body);
    assert!(r.body.contains("subject-of-the-intruder"));
    let manage = format!("{PREFIX}/login?next=account:identities");
    assert!(r.body.contains(&manage), "{}", r.body);
    let mut b = lab.browser();
    let r = b.login(&manage, "alice", "replacement password").await;
    assert_eq!(r.location(), format!("{PREFIX}/account/identities"));
    let page = b.get(&r.location()).await;
    assert!(page.body.contains("subject-of-the-intruder"));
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
