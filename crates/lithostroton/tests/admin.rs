//! Explicitly granted administrative OAuth sessions and changes to host permissions.
#![allow(clippy::unwrap_used)]
mod common;

use std::sync::atomic::Ordering;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::*;
use http::StatusCode;
use lithostroton::{ADMIN_SCOPE, RateLimits, Store};
use serde_json::Value;
use sha2::{Digest, Sha256};

fn admin_scope(device: &str) -> String {
    format!("{} {ADMIN_SCOPE}", scope(device))
}

async fn approve(b: &mut Browser<'_>, page: &Resp, path: &str, reference: &str) -> Resp {
    let action = format!("action=\"{PREFIX}/{path}\"");
    let form = page.body.split(&action).nth(1).unwrap();
    let csrf = hidden_in(form, "csrf").unwrap();
    let id = hidden_in(form, reference).unwrap();
    let confirmation = hidden_in(form, "admin_confirmation").unwrap();
    b.post(
        path,
        &[
            ("csrf", &csrf),
            (reference, &id),
            ("action", "allow"),
            ("admin_confirmation", &confirmation),
        ],
    )
    .await
}

#[tokio::test]
async fn admin_scope_checks_user_client_consent_exchange_refresh_and_live_api_access() {
    let lab = Lab::with(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    assert!(
        !lab.metadata().await["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == ADMIN_SCOPE)
    );
    lab.host.set_admin_permission(&lab.alice, &client, true);
    assert!(
        lab.metadata().await["scopes_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == ADMIN_SCOPE)
    );
    let ordinary = lab.sign_in(&client, "ORDINARY").await;
    assert!(
        !lab.host
            .permits_admin_request(ordinary["access_token"].as_str().unwrap())
    );
    let mut b = lab.browser();
    let pkce = Pkce::new();
    let params = AuthParams::new(&client, "ADMIN", &pkce).set("scope", &admin_scope("ADMIN"));

    let mut meta = web_client();
    meta["client_name"] = "Second application".into();
    let other = lab.register(meta).await;
    let r = b.get(&params.clone().set("client_id", &other).url()).await;
    let r = b.login(&r.location(), "alice", PASSWORD).await;
    let refused = b.get(&r.location()).await;
    assert_eq!(
        callback_params(&refused.location())["error"],
        "access_denied"
    );

    let page = b.authorize_to_consent(&params).await;
    assert!(page.body.contains("Allow administrator access"));
    let r = b.answer_consent(&page, "allow").await;
    assert_eq!(callback_params(&r.location())["error"], "access_denied");

    let page = b.authorize_to_consent(&params).await;
    lab.host.set_admin_permission(&lab.alice, &client, false);
    let r = approve(&mut b, &page, "consent", "req").await;
    assert_eq!(callback_params(&r.location())["error"], "access_denied");

    for permitted_at_exchange in [false, true] {
        lab.host.set_admin_permission(&lab.alice, &client, true);
        let page = b.authorize_to_consent(&params).await;
        let r = approve(&mut b, &page, "consent", "req").await;
        let code = callback_params(&r.location())["code"].clone();
        lab.host
            .set_admin_permission(&lab.alice, &client, permitted_at_exchange);
        let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
        if !permitted_at_exchange {
            assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
            continue;
        }
        let granted = r.json();
        assert_eq!(granted["scope"], admin_scope("ADMIN"));
        assert!(
            lab.host
                .permits_admin_request(granted["access_token"].as_str().unwrap())
        );
        let refreshed = lab
            .token(&[
                ("client_id", &client),
                ("grant_type", "refresh_token"),
                ("refresh_token", granted["refresh_token"].as_str().unwrap()),
            ])
            .await
            .json();
        assert_eq!(refreshed["scope"], admin_scope("ADMIN"));
        let access = refreshed["access_token"].as_str().unwrap();
        assert!(lab.host.permits_admin_request(access));
        lab.host.set_admin_permission(&lab.alice, &client, false);
        assert!(!lab.host.permits_admin_request(access));
        let refused = lab
            .token(&[
                ("client_id", &client),
                ("grant_type", "refresh_token"),
                (
                    "refresh_token",
                    refreshed["refresh_token"].as_str().unwrap(),
                ),
            ])
            .await;
        assert_oauth_error(&refused, StatusCode::BAD_REQUEST, "invalid_grant");
    }
}

async fn refresh(lab: &Lab, client: &str, refresh_token: &str, scope: Option<&str>) -> Resp {
    let mut fields = vec![
        ("client_id", client),
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh_token),
    ];
    if let Some(scope) = scope {
        fields.push(("scope", scope));
    }
    lab.token(&fields).await
}

/// A browser signs alice in and approves administrator access: the code and its verifier.
async fn admin_code(lab: &Lab, client: &str, device: &str) -> (String, Pkce) {
    let mut b = lab.browser();
    let pkce = Pkce::new();
    let params = AuthParams::new(client, device, &pkce).set("scope", &admin_scope(device));
    let page = b.authorize_to_consent(&params).await;
    let r = approve(&mut b, &page, "consent", "req").await;
    let code = callback_params(&r.location())["code"].clone();
    (code, pkce)
}

async fn admin_sign_in(lab: &Lab, client: &str, device: &str) -> Value {
    let (code, pkce) = admin_code(lab, client, device).await;
    let r = exchange(lab, &code, client, WEB_REDIRECT, &pkce.verifier).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()
}

async fn device_authorize(lab: &Lab, client: &str, scope: &str) -> Resp {
    lab.post_form("oauth2/device", &[("client_id", client), ("scope", scope)])
        .await
}

async fn poll(lab: &Lab, client: &str, device_code: &str) -> Resp {
    lab.token(&[
        ("client_id", client),
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", device_code),
    ])
    .await
}

#[tokio::test]
async fn admin_scope_needs_the_capability_and_the_authorization_code_grant() {
    let lab = Lab::with(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    let pkce = Pkce::new();
    let params = AuthParams::new(&client, "ADMIN", &pkce).set("scope", &admin_scope("ADMIN"));

    // a host without the capability knows no such scope
    let r = lab.get(&params.url()).await;
    assert_eq!(callback_params(&r.location())["error"], "invalid_scope");
    let r = device_authorize(&lab, &client, &admin_scope("PHONE")).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_scope");

    // with it, the authorization code grant asks the user; the device grant never does: its
    // tokens go to whoever polls, and anyone can register the same client
    lab.host.set_admin_permission(&lab.alice, &client, true);
    let r = lab.get(&params.url()).await;
    assert!(r.location().contains("/login?next="), "{}", r.location());
    let r = device_authorize(&lab, &client, &admin_scope("PHONE")).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_scope");
    assert!(
        r.json()["error_description"]
            .as_str()
            .unwrap()
            .contains("authorization code grant"),
        "{}",
        r.body
    );
    assert_eq!(
        device_authorize(&lab, &client, &scope("PHONE"))
            .await
            .status,
        StatusCode::OK
    );
}

/// Gives a stored device grant the administrator scope, as one requested before the device
/// authorization endpoint refused it.
async fn grant_admin_scope(lab: &Lab, device_code: &str) {
    let key = URL_SAFE_NO_PAD.encode(Sha256::digest(device_code.as_bytes()));
    let raw = lab.store.get("device_grant", &key).await.unwrap().unwrap();
    let mut grant: Value = serde_json::from_slice(&raw).unwrap();
    grant["scope"] = format!("{} {ADMIN_SCOPE}", grant["scope"].as_str().unwrap()).into();
    let new = serde_json::to_vec(&grant).unwrap();
    let keep = lab.clock.clock().now() + 10 * MINUTE;
    assert!(
        lab.store
            .replace("device_grant", &key, &raw, &new, Some(keep))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn administrative_device_grants_from_before_the_upgrade_are_refused() {
    let lab = Lab::with(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    lab.host.set_admin_permission(&lab.alice, &client, true);
    let mut b = lab.browser();
    b.sign_app_in(&client, "WEB").await;
    let link_form = |page: &Resp| {
        let form = page
            .body
            .split(&format!("action=\"{PREFIX}/link\""))
            .nth(1)
            .unwrap()
            .to_owned();
        (
            hidden_in(&form, "csrf").unwrap(),
            hidden_in(&form, "code").unwrap(),
        )
    };

    // waiting for the user: the page and its form no longer know it, the poll ends it
    let pending = device_authorize(&lab, &client, &scope("PHONE"))
        .await
        .json();
    let link = pending["verification_uri_complete"].as_str().unwrap();
    let (csrf, code) = link_form(&b.get(link).await);
    grant_admin_scope(&lab, pending["device_code"].as_str().unwrap()).await;
    let page = b.get(link).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND, "{}", page.body);
    assert!(!page.body.contains("Administrator"));
    let r = b
        .post(
            "link",
            &[("csrf", &csrf), ("code", &code), ("action", "allow")],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    let r = poll(&lab, &client, pending["device_code"].as_str().unwrap()).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");

    // approved before the upgrade: no tokens
    let approved = device_authorize(&lab, &client, &scope("TABLET"))
        .await
        .json();
    let (csrf, code) = link_form(
        &b.get(approved["verification_uri_complete"].as_str().unwrap())
            .await,
    );
    let r = b
        .post(
            "link",
            &[("csrf", &csrf), ("code", &code), ("action", "allow")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let device_code = approved["device_code"].as_str().unwrap();
    grant_admin_scope(&lab, device_code).await;
    let r = poll(&lab, &client, device_code).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    lab.clock.advance(MINUTE);
    let r = poll(&lab, &client, device_code).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    assert_eq!(lab.host.device_ids(&lab.alice), ["WEB"]);
}

#[tokio::test]
async fn a_refresh_neither_adds_nor_keeps_administrator_access() {
    let lab = Lab::with(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    lab.host.set_admin_permission(&lab.alice, &client, true);

    let ordinary = lab.sign_in(&client, "ORDINARY").await;
    let token = ordinary["refresh_token"].as_str().unwrap();
    let r = refresh(&lab, &client, token, Some(&admin_scope("ORDINARY"))).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_scope");
    let r = refresh(&lab, &client, token, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["scope"], scope("ORDINARY"));
    assert!(
        !lab.host
            .permits_admin_request(r.json()["access_token"].as_str().unwrap())
    );

    let granted = admin_sign_in(&lab, &client, "ADMIN").await;
    lab.host.disable_admin_authorization();
    let r = refresh(
        &lab,
        &client,
        granted["refresh_token"].as_str().unwrap(),
        None,
    )
    .await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
}

#[tokio::test]
async fn administrator_tokens_need_the_permission_even_if_the_host_trusts_the_consent() {
    let (lab, host) = Lab::with_wrapped_host(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    // the wrapped host's issuing and refreshing never refuse this pair
    lab.host.set_admin_permission(&lab.alice, &client, true);

    let (code, pkce) = admin_code(&lab, &client, "ADMIN").await;
    host.admin_allowed.store(false, Ordering::Relaxed);
    let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    assert!(lab.host.device_ids(&lab.alice).is_empty());

    host.admin_allowed.store(true, Ordering::Relaxed);
    let granted = admin_sign_in(&lab, &client, "ADMIN").await;
    let token = granted["refresh_token"].as_str().unwrap();
    host.admin_allowed.store(false, Ordering::Relaxed);
    let r = refresh(&lab, &client, token, None).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    // the refusal was Lithostroton's own
    host.admin_allowed.store(true, Ordering::Relaxed);
    let r = refresh(&lab, &client, token, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["scope"], admin_scope("ADMIN"));
}
