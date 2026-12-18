//! Registration passes need a verified CAPTCHA for the same site, action and browser.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;
use async_trait::async_trait;
use common::*;
use http::StatusCode;
use lithostroton::{
    CaptchaConfig, CaptchaProvider, CaptchaVerdict, CaptchaVerification, Host, HostError,
    RateLimits,
};
use std::sync::Arc;

struct Verifier;

#[async_trait]
impl CaptchaVerification for Verifier {
    async fn verify(&self, site_key: &str, token: &str) -> Result<CaptchaVerdict, HostError> {
        assert_eq!(site_key, "public-widget-key");
        Ok(CaptchaVerdict {
            success: token != "failed",
            hostname: Some(if token == "not-provided" {
                "not-provided".to_owned()
            } else if token == "other-site" {
                "elsewhere.example".to_owned()
            } else {
                url::Url::parse(ISSUER)
                    .unwrap()
                    .host_str()
                    .unwrap()
                    .to_owned()
            }),
            action: Some(
                if token == "other-action" {
                    "checkout"
                } else {
                    "register"
                }
                .into(),
            ),
        })
    }
}

#[tokio::test]
async fn registration_requires_a_single_use_proof_from_the_browser() {
    let lab = Lab::with(|c| {
        c.registration = true;
        c.rate_limits = RateLimits::unlimited();
        c.registration_policy.captcha = Some(CaptchaConfig::with_verifier(
            CaptchaProvider::Turnstile,
            "public-widget-key".into(),
            Arc::new(Verifier),
        ));
    })
    .await;
    let mut browser = lab.browser();
    let page = browser.get("register").await;
    assert!(page.body.contains("public-widget-key"));
    assert!(!page.body.contains("type=\"password\""));
    let csrf = page.hidden("csrf");
    for token in ["failed", "other-site", "other-action"] {
        let r = browser
            .post(
                "register/captcha",
                &[("csrf", &csrf), ("cf-turnstile-response", token)],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        // the challenge again, to solve anew, with what went wrong
        assert!(
            r.body
                .contains("<title>Error: Complete the registration check · example.org</title>"),
            "{}",
            r.body
        );
        assert!(r.body.contains("role=\"alert\""), "{}", r.body);
        assert!(r.body.contains("public-widget-key"), "{}", r.body);
    }
    // a check that was not solved is not "a form not accepted" either
    let r = browser.post("register/captcha", &[("csrf", &csrf)]).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("was not completed"), "{}", r.body);
    assert!(r.body.contains("public-widget-key"), "{}", r.body);
    let complete = [("csrf", csrf.as_str()), ("cf-turnstile-response", "good")];
    let r = browser.post("register/captcha", &complete).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let form = browser.get(&r.location()).await;
    assert!(form.body.contains("type=\"password\""));
    assert!(!form.body.contains("challenges.cloudflare.com"));
    assert!(
        !form
            .header("content-security-policy")
            .unwrap()
            .contains("challenges.cloudflare.com")
    );
    assert!(
        !lab.browser()
            .get("register")
            .await
            .body
            .contains("type=\"password\"")
    );
    let csrf_register = form.hidden("csrf");
    let r = browser
        .post(
            "register",
            &[
                ("csrf", &csrf_register),
                ("username", "newuser"),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        lab.host
            .check_password("newuser", PASSWORD)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        browser
            .get("register")
            .await
            .body
            .contains("public-widget-key")
    );
    assert_eq!(
        browser.post("register/captcha", &complete).await.status,
        StatusCode::BAD_REQUEST
    );
}

fn captcha(provider: CaptchaProvider) -> Option<CaptchaConfig> {
    Some(CaptchaConfig::with_verifier(
        provider,
        "public-widget-key".into(),
        Arc::new(Verifier),
    ))
}

/// Answers the challenge page `page` with the widget's `field` set to `token`.
async fn solve(b: &mut Browser<'_>, page: &Resp, field: &str, token: &str) -> Resp {
    let csrf = page.hidden("csrf");
    let next = page.hidden("next");
    b.post(
        "register/captcha",
        &[("csrf", &csrf), ("next", &next), (field, token)],
    )
    .await
}

#[tokio::test]
async fn hostname_of_the_widget_must_be_the_issuers() {
    for (provider, field) in [
        (CaptchaProvider::Hcaptcha, "h-captcha-response"),
        (CaptchaProvider::RecaptchaV2, "g-recaptcha-response"),
        (CaptchaProvider::Turnstile, "cf-turnstile-response"),
    ] {
        let lab = Lab::with(|c| {
            c.registration = true;
            c.registration_policy.captcha = captcha(provider);
        })
        .await;
        let mut b = lab.browser();
        let page = b.get("register").await;
        // a page elsewhere that shows our public site key, or a verdict without the host
        for token in ["other-site", "not-provided"] {
            let r = solve(&mut b, &page, field, token).await;
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{provider:?} {token}");
        }
        assert!(b.get("register").await.body.contains("public-widget-key"));
        let r = solve(&mut b, &page, field, "good").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{provider:?}: {}", r.body);
        assert!(
            b.get(&r.location())
                .await
                .body
                .contains("type=\"password\"")
        );
    }
}

struct Down;

#[async_trait]
impl CaptchaVerification for Down {
    async fn verify(&self, _: &str, _: &str) -> Result<CaptchaVerdict, HostError> {
        Err(HostError::Failed("unreachable".into()))
    }
}

#[tokio::test]
async fn an_unreachable_verifier_fails_closed() {
    let lab = Lab::with(|c| {
        c.registration = true;
        c.registration_policy.captcha = Some(CaptchaConfig::with_verifier(
            CaptchaProvider::Turnstile,
            "public-widget-key".into(),
            Arc::new(Down),
        ));
    })
    .await;
    let mut b = lab.browser();
    let page = b.get("register").await;
    let r = solve(&mut b, &page, "cf-turnstile-response", "good").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE, "{}", r.body);
    assert_eq!(lab.store.count("registration_captcha"), 0);
    assert!(!b.get("register").await.body.contains("type=\"password\""));
}

#[tokio::test]
async fn challenge_page_allows_only_the_widget() {
    for provider in [
        CaptchaProvider::Turnstile,
        CaptchaProvider::Hcaptcha,
        CaptchaProvider::RecaptchaV2,
    ] {
        let lab = Lab::with(|c| {
            c.registration = true;
            c.registration_policy.captcha = captcha(provider);
        })
        .await;
        let page = lab.browser().get("register").await;
        assert!(page.body.contains("public-widget-key"));
        let csp = page.header("content-security-policy").unwrap();
        let directives: Vec<&str> = csp.split(';').map(str::trim).collect();
        for kept in [
            "default-src 'none'",
            "frame-ancestors 'none'",
            "form-action 'self'",
            "base-uri 'none'",
        ] {
            assert!(directives.contains(&kept), "{provider:?}: {csp}");
        }
        assert!(!csp.contains("unsafe"), "{csp}");
        assert_eq!(
            page.header("referrer-policy").as_deref(),
            Some("same-origin")
        );
        assert_eq!(page.header("x-frame-options").as_deref(), Some("DENY"));
    }
}

const ADDRESS: &str = "new@example.net";

async fn mail_lab() -> Lab {
    Lab::with_host(
        |c| {
            c.registration = true;
            c.rate_limits = RateLimits::unlimited();
            c.registration_policy.require_email = true;
            c.registration_policy.captcha = captcha(CaptchaProvider::Turnstile);
        },
        |host| host.enable_account_email(),
    )
    .await
}

fn csrf_for(page: &Resp, path: &str) -> String {
    let action = format!("action=\"{PREFIX}/{path}\"");
    hidden_in(page.body.split(&action).nth(1).unwrap(), "csrf").unwrap()
}

/// Asks for a registration code from the registration page `page`.
async fn send(b: &mut Browser<'_>, page: &Resp, address: &str) -> Resp {
    let csrf = csrf_for(page, "register/email");
    b.post(
        "register/email",
        &[("csrf", &csrf), ("email", address), ("next", "account")],
    )
    .await
}

fn is_challenge(r: &Resp) -> bool {
    r.status == StatusCode::OK
        && r.body.contains("public-widget-key")
        && !r.body.contains("type=\"password\"")
}

#[tokio::test]
async fn one_solved_check_sends_only_a_few_registration_codes() {
    let lab = mail_lab().await;
    let mut b = lab.browser();
    let challenge = b.get("register").await;
    let r = solve(&mut b, &challenge, "cf-turnstile-response", "first").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let form = b.get(&r.location()).await;
    let addresses: Vec<String> = (0..4).map(|i| format!("user{i}@example.net")).collect();
    for address in &addresses[..3] {
        assert_eq!(send(&mut b, &form, address).await.status, StatusCode::OK);
        assert!(lab.host.take_email_code(address).is_some());
    }
    // the same browser cookie on any number of machines: each code needs another check
    let mut copy = lab.browser();
    copy.cookies.clone_from(&b.cookies);
    copy.ip = "198.51.100.7".into();
    let over = send(&mut copy, &form, &addresses[3]).await;
    assert!(is_challenge(&over), "{}", over.body);
    assert!(lab.host.take_email_code(&addresses[3]).is_none());
    // a check solved again allows more codes
    let r = solve(&mut copy, &over, "cf-turnstile-response", "second").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        send(&mut b, &form, &addresses[3]).await.status,
        StatusCode::OK
    );
    assert!(lab.host.take_email_code(&addresses[3]).is_some());
}

#[tokio::test]
async fn registration_mail_needs_a_check_for_the_same_registration() {
    let lab = mail_lab().await;
    let mut b = lab.browser();
    let challenge = b.get("register").await;
    let r = solve(&mut b, &challenge, "cf-turnstile-response", "good").await;
    let form = b.get(&r.location()).await;
    // the proof is for registering towards the account page, not for another sign-in
    let csrf = csrf_for(&form, "register/email");
    let other = b
        .post(
            "register/email",
            &[
                ("csrf", &csrf),
                ("email", ADDRESS),
                ("next", "account:email"),
            ],
        )
        .await;
    assert!(is_challenge(&other), "{}", other.body);
    assert!(lab.host.take_email_code(ADDRESS).is_none());
    // nor once it has expired
    lab.clock.advance(std::time::Duration::from_secs(11 * 60));
    let late = send(&mut b, &form, ADDRESS).await;
    assert!(is_challenge(&late), "{}", late.body);
    assert!(lab.host.take_email_code(ADDRESS).is_none());
}

#[tokio::test]
async fn a_code_sent_late_in_the_check_can_still_be_used() {
    let lab = mail_lab().await;
    let mut b = lab.browser();
    let challenge = b.get("register").await;
    let r = solve(&mut b, &challenge, "cf-turnstile-response", "good").await;
    let form = b.get(&r.location()).await;
    lab.clock.advance(std::time::Duration::from_secs(9 * 60));
    assert_eq!(send(&mut b, &form, ADDRESS).await.status, StatusCode::OK);
    let code = lab.host.take_email_code(ADDRESS).unwrap().code;
    // past the check's ten minutes, within the code's fifteen
    lab.clock.advance(std::time::Duration::from_secs(14 * 60));
    let form = b.get("register?next=account").await;
    assert!(form.body.contains("type=\"password\""), "{}", form.body);
    let r = b
        .post(
            "register",
            &[
                ("csrf", &csrf_for(&form, "register")),
                ("next", "account"),
                ("username", "newuser"),
                ("password", PASSWORD),
                ("password2", PASSWORD),
                ("email", ADDRESS),
                ("email_code", &code),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(lab.store.count("registration_captcha"), 0);
}
