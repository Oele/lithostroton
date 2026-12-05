//! Explicitly granted administrative OAuth sessions and changes to host permissions.
#![allow(clippy::unwrap_used)]
mod common;

use common::*;
use http::StatusCode;
use lithostroton::{ADMIN_SCOPE, RateLimits};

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
    b.login("login", "alice", PASSWORD).await;
    let pkce = Pkce::new();
    let params = AuthParams::new(&client, "ADMIN", &pkce).set("scope", &admin_scope("ADMIN"));

    let mut meta = web_client();
    meta["client_name"] = "Second application".into();
    let other = lab.register(meta).await;
    let r = b.get(&params.clone().set("client_id", &other).url()).await;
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

#[tokio::test]
async fn administrative_device_requests_are_visible_and_checked_on_approval() {
    let lab = Lab::with(|c| c.rate_limits = RateLimits::unlimited()).await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.login("login", "alice", PASSWORD).await;
    for permitted in [false, true] {
        lab.host.set_admin_permission(&lab.alice, &client, true);
        let d = lab
            .post_form(
                "oauth2/device",
                &[("client_id", &client), ("scope", &admin_scope("PHONE"))],
            )
            .await
            .json();
        let page = b
            .get(d["verification_uri_complete"].as_str().unwrap())
            .await;
        assert!(page.body.contains("Administrator access requested"));
        lab.host
            .set_admin_permission(&lab.alice, &client, permitted);
        approve(&mut b, &page, "link", "code").await;
        let r = lab
            .token(&[
                ("client_id", &client),
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", d["device_code"].as_str().unwrap()),
            ])
            .await;
        if permitted {
            assert_eq!(r.status, StatusCode::OK, "{}", r.body);
            assert!(
                lab.host
                    .permits_admin_request(r.json()["access_token"].as_str().unwrap())
            );
        } else {
            assert_oauth_error(&r, StatusCode::BAD_REQUEST, "access_denied");
        }
    }
}
