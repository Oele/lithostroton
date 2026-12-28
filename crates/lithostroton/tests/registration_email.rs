//! Browser-bound email proofs through self-registration and the resulting account.
#![allow(clippy::expect_used)]

mod common;

use common::*;
use http::StatusCode;
use lithostroton::{Host, RateLimits};

const ADDRESS: &str = "new@example.net";

async fn lab() -> Lab {
    Lab::with_host(
        |cfg| {
            cfg.registration = true;
            cfg.registration_policy.allowed_emails = vec!["@example.net".into()];
            cfg.registration_policy.minimum_password_length = 16;
            cfg.rate_limits = RateLimits::unlimited();
        },
        |host| host.enable_account_email(),
    )
    .await
}

fn csrf_for(page: &Resp, path: &str) -> String {
    let action = format!("action=\"{PREFIX}/{path}\"");
    hidden_in(
        page.body.split(&action).nth(1).expect("form action"),
        "csrf",
    )
    .expect("form token")
}

async fn send(browser: &mut Browser<'_>, address: &str) -> Resp {
    let page = browser.get("register").await;
    let csrf = csrf_for(&page, "register/email");
    browser
        .post(
            "register/email",
            &[("csrf", &csrf), ("email", address), ("next", "account")],
        )
        .await
}

async fn signup(browser: &mut Browser<'_>, name: &str, address: &str, code: &str) -> Resp {
    let form = browser.get("register").await;
    let csrf = csrf_for(&form, "register");
    browser
        .post(
            "register",
            &[
                ("csrf", &csrf),
                ("username", name),
                ("password", PASSWORD),
                ("password2", PASSWORD),
                ("email", address),
                ("email_code", code),
                ("next", "account"),
            ],
        )
        .await
}

#[tokio::test]
async fn latest_code_binds_one_new_account_to_the_requesting_browser_and_mailbox() {
    let lab = lab().await;
    let mut browser = lab.browser();
    assert_eq!(
        send(&mut browser, "new@elsewhere.org").await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(lab.host.take_email_code("new@elsewhere.org").is_none());
    assert_eq!(send(&mut browser, ADDRESS).await.status, StatusCode::OK);
    let old = lab.host.take_email_code(ADDRESS).expect("first mail").code;
    assert_eq!(send(&mut browser, ADDRESS).await.status, StatusCode::OK);
    let code = lab.host.take_email_code(ADDRESS).expect("second mail").code;
    for (address, proof) in [
        (ADDRESS, old.as_str()),
        ("other@example.net", code.as_str()),
    ] {
        assert_eq!(
            signup(&mut browser, "bob", address, proof).await.status,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        signup(&mut lab.browser(), "bob", ADDRESS, &code)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let mut same_browser = lab.browser();
    same_browser.cookies.clone_from(&browser.cookies);
    // typed over from the mail
    let typed = code.replace('-', " ").to_lowercase();
    let (a, b) = tokio::join!(
        signup(&mut browser, "bob", ADDRESS, &code),
        signup(&mut same_browser, "carol", ADDRESS, &typed)
    );
    let winner = match (a.status, b.status) {
        (StatusCode::SEE_OTHER, StatusCode::BAD_REQUEST) => "@bob:example.org",
        (StatusCode::BAD_REQUEST, StatusCode::SEE_OTHER) => "@carol:example.org",
        _ => panic!(
            "unexpected registration outcomes {} {}: {} {}",
            a.status, b.status, a.body, b.body
        ),
    };
    assert_eq!(
        lab.host
            .account_email()
            .expect("email")
            .verified_user(ADDRESS)
            .await
            .expect("owner")
            .as_deref(),
        Some(winner)
    );
    assert_eq!(
        lab.browser().login("login", ADDRESS, PASSWORD).await.status,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn the_code_step_holds_the_address_the_code_went_to() {
    const QUOTED: &str = "o'brien&co@example.net";
    const QUOTED_HTML: &str = "o&#39;brien&amp;co@example.net";
    let lab = lab().await;
    let mut browser = lab.browser();
    let page = browser.get("register").await;
    let sent = browser
        .submit(&page, "register/email", "", &[("email", QUOTED)])
        .await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    assert!(
        sent.body.contains(&format!(
            "Check the inbox of <strong>{QUOTED_HTML}</strong>"
        )),
        "{}",
        sent.body
    );
    // both the form that sends a code and the account form hold the address
    assert_eq!(
        sent.body
            .matches(&format!("value=\"{QUOTED_HTML}\""))
            .count(),
        2,
        "{}",
        sent.body
    );
    assert!(!sent.body.contains("o'brien"), "{}", sent.body);
    let code = lab.host.take_email_code(QUOTED).expect("mail").code;
    let r = browser
        .submit(
            &sent,
            "register",
            "",
            &[
                ("username", "bob"),
                ("email_code", &code),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.location(), format!("{PREFIX}/account/"));
    assert_eq!(
        lab.host
            .account_email()
            .expect("email")
            .verified_user(QUOTED)
            .await
            .expect("owner")
            .as_deref(),
        Some("@bob:example.org")
    );
}

#[tokio::test]
async fn another_code_needs_no_address_typed_and_only_the_latest_works() {
    let lab = lab().await;
    let mut browser = lab.browser();
    let page = browser.get("register").await;
    let first = browser
        .submit(&page, "register/email", "", &[("email", ADDRESS)])
        .await;
    let old = lab.host.take_email_code(ADDRESS).expect("first mail").code;
    let again = browser.submit(&first, "register/email", "", &[]).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    let code = lab.host.take_email_code(ADDRESS).expect("second mail").code;
    let typed = |code| {
        [
            ("username", "bob"),
            ("email_code", code),
            ("password", PASSWORD),
            ("password2", PASSWORD),
        ]
    };
    let r = browser
        .submit(&again, "register", "", &typed(old.as_str()))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let r = browser
        .submit(&again, "register", "", &typed(code.as_str()))
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

#[tokio::test]
async fn email_and_password_policies_also_apply_after_registration() {
    let lab = lab().await;
    let mut browser = lab.browser();
    send(&mut browser, ADDRESS).await;
    let code = lab.host.take_email_code(ADDRESS).expect("mail").code;
    assert_eq!(
        signup(&mut browser, "bob", ADDRESS, &code).await.status,
        StatusCode::SEE_OTHER
    );
    let page = browser.get("account/email").await;
    let csrf = csrf_for(&page, "account/email");
    let r = browser
        .post(
            "account/email",
            &[
                ("csrf", &csrf),
                ("action", "send"),
                ("address", "blocked@example.org"),
                ("current", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(lab.host.take_email_code("blocked@example.org").is_none());

    let mut guest = lab.browser();
    let page = guest.get("recover").await;
    let csrf = csrf_for(&page, "recover");
    guest
        .post(
            "recover",
            &[("csrf", &csrf), ("action", "request"), ("address", ADDRESS)],
        )
        .await;
    let code = lab
        .host
        .take_email_code(ADDRESS)
        .expect("recovery mail")
        .code;
    for (password, expected) in [
        ("eight chars", StatusCode::BAD_REQUEST),
        ("a sufficiently long passphrase", StatusCode::OK),
    ] {
        let r = guest
            .post(
                "recover",
                &[
                    ("csrf", &csrf),
                    ("action", "reset"),
                    ("code", &code),
                    ("new", password),
                    ("new2", password),
                ],
            )
            .await;
        assert_eq!(r.status, expected, "{}", r.body);
    }
    assert!(
        lab.host
            .check_password("bob", "a sufficiently long passphrase")
            .await
            .expect("password check")
            .is_some()
    );
}

#[tokio::test]
async fn registration_mail_requires_its_form_token_and_proof_expires() {
    let lab = lab().await;
    let mut browser = lab.browser();
    let page = browser.get("register").await;
    let wrong = csrf_for(&page, "register");
    let r = browser
        .post("register/email", &[("csrf", &wrong), ("email", ADDRESS)])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(lab.host.take_email_code(ADDRESS).is_none());
    send(&mut browser, ADDRESS).await;
    let mail = lab
        .host
        .take_email_code(ADDRESS)
        .expect("registration mail");
    for (_, key, value) in lab.store.dump() {
        assert!(!key.contains(&mail.code));
        assert!(!String::from_utf8_lossy(&value).contains(&mail.code));
    }
    lab.clock.advance(std::time::Duration::from_secs(15 * 60));
    assert_eq!(
        signup(&mut browser, "expired", ADDRESS, &mail.code)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert!(
        lab.host
            .check_password("expired", PASSWORD)
            .await
            .expect("password check")
            .is_none()
    );
}

#[tokio::test]
async fn refused_invitation_explains_how_to_retry_a_consumed_mail_proof() {
    let lab = Lab::with_host(
        |cfg| {
            cfg.registration = true;
            cfg.registration_policy.require_email = true;
            cfg.registration_policy.require_token = true;
        },
        |host| host.enable_account_email(),
    )
    .await;
    let mut b = lab.browser();
    send(&mut b, ADDRESS).await;
    let mail = lab
        .host
        .take_email_code(ADDRESS)
        .expect("registration mail");
    let page = b.get("register").await;
    let csrf = csrf_for(&page, "register");
    let result = b
        .post(
            "register",
            &[
                ("csrf", &csrf),
                ("username", "bob"),
                ("email", ADDRESS),
                ("email_code", &mail.code),
                ("registration_token", "expired"),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(result.status, StatusCode::BAD_REQUEST);
    assert!(result.body.contains("invitation"));
    assert!(result.body.contains("Request a new email code"));
    assert!(result.body.contains("Return to registration"));
}
