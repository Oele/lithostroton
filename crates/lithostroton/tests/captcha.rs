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
    }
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

#[tokio::test]
async fn hcaptcha_accepts_sitekey_verification_without_a_hostname() {
    let lab = Lab::with(|c| {
        c.registration = true;
        c.registration_policy.captcha = Some(CaptchaConfig::with_verifier(
            CaptchaProvider::Hcaptcha,
            "public-widget-key".into(),
            Arc::new(Verifier),
        ));
    })
    .await;
    let mut b = lab.browser();
    let page = b.get("register").await;
    let completion = b
        .post(
            "register/captcha",
            &[
                ("csrf", &page.hidden("csrf")),
                ("h-captcha-response", "not-provided"),
            ],
        )
        .await;
    assert_eq!(
        completion.status,
        StatusCode::SEE_OTHER,
        "{}",
        completion.body
    );
}
