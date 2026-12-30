//! The account pages: the account management URL of the specification (MSC4191).

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use http::StatusCode;
use lithostroton::{AccountDeactivation, Host};
use serde_json::json;

async fn signed_in_browser(lab: &Lab) -> Browser<'_> {
    let mut b = lab.browser();
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.location().ends_with("/account/"), "{}", r.location());
    b
}

/// The CSRF token of the form posting to `action` on the page.
fn form_csrf(page: &Resp, action: &str) -> String {
    let marker = format!("action=\"{PREFIX}/{action}\"");
    let form = page
        .body
        .split(&marker)
        .nth(1)
        .unwrap_or_else(|| panic!("no form {action}"));
    hidden_in(form, "csrf").unwrap()
}

#[tokio::test]
async fn metadata_advertises_the_account_url() {
    let lab = Lab::new().await;
    let m = lab.metadata().await;
    assert_eq!(m["account_management_uri"], format!("{ISSUER}account/"));
    assert_eq!(
        m["account_management_actions_supported"],
        json!([
            "org.matrix.profile",
            "org.matrix.devices_list",
            "org.matrix.device_view",
            "org.matrix.device_delete",
            "org.matrix.cross_signing_reset",
            "org.matrix.account_deactivate",
        ])
    );
    let lab = Lab::with(|c| c.account_management = false).await;
    let m = lab.metadata().await;
    assert!(m.get("account_management_uri").is_none());
    assert_eq!(lab.get("account/").await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        lab.get("account/deactivate").await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        lab.get("account/?action=org.matrix.account_deactivate")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn overview_needs_sign_in() {
    let lab = Lab::new().await;
    let r = lab.get("account/").await;
    assert!(
        r.location().ends_with("/login?next=account"),
        "{}",
        r.location()
    );
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/").await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("@alice:example.org"));
    assert!(page.body.contains("Sessions"));
}

/// Device IDs with characters that mean something in a query (`+`, `/`, `&`, `=`) survive the
/// way through sign-in and back.
#[tokio::test]
async fn deep_links_keep_device_ids_with_query_characters() {
    const DEVICE: &str = "ab+c/d&e=f";
    const ENCODED: &str = "ab%2Bc%2Fd%26e%3Df";
    let lab = Lab::new().await;
    let client_id = lab.register_web().await;
    lab.sign_in(&client_id, DEVICE).await;
    lab.sign_in(&client_id, "LAPTOP02").await;

    let mut b = lab.browser();
    let r = b
        .get(&format!(
            "account/?action=org.matrix.device_delete&device_id={ENCODED}"
        ))
        .await;
    assert!(
        r.location()
            .ends_with(&format!("/account/sign-out?device_id={ENCODED}")),
        "{}",
        r.location()
    );
    let r = b.get(&r.location()).await;
    assert!(
        r.location()
            .contains(&format!("/login?next=account:sign-out:{ENCODED}")),
        "{}",
        r.location()
    );
    let r = b.login(&r.location(), "alice", PASSWORD).await;
    assert!(
        r.location()
            .ends_with(&format!("/account/sign-out?device_id={ENCODED}")),
        "{}",
        r.location()
    );
    let page = b.get(&r.location()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(page.body.contains("ab+c/d&amp;e=f"), "{}", page.body);
    let csrf = form_csrf(&page, "account/sign-out");
    let r = b
        .post(
            "account/sign-out",
            &[("csrf", &csrf), ("device_id", DEVICE)],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(lab.host.device_ids(&lab.alice), vec!["LAPTOP02"]);
}

#[tokio::test]
async fn device_delete_deep_link_signs_in_and_comes_back() {
    let lab = Lab::new().await;
    let client_id = lab.register_web().await;
    let t = lab.sign_in(&client_id, "PHONE01").await;
    lab.sign_in(&client_id, "LAPTOP02").await;

    // as a client links it: the account URL with the action and the device
    let mut b = lab.browser();
    let r = b
        .get("account/?action=org.matrix.device_delete&device_id=PHONE01")
        .await;
    assert!(
        r.location()
            .ends_with("/account/sign-out?device_id=PHONE01"),
        "{}",
        r.location()
    );
    let r = b.get(&r.location()).await;
    assert!(
        r.location()
            .contains("/login?next=account:sign-out:PHONE01"),
        "{}",
        r.location()
    );
    let r = b.login(&r.location(), "alice", PASSWORD).await;
    assert!(
        r.location()
            .ends_with("/account/sign-out?device_id=PHONE01"),
        "{}",
        r.location()
    );
    let page = b.get(&r.location()).await;
    assert!(page.body.contains("PHONE01"));
    assert!(
        page.body.contains("Test Client"),
        "the client's name is shown"
    );
    let csrf = form_csrf(&page, "account/sign-out");

    // without the token: nothing happens
    let r = b
        .post("account/sign-out", &[("device_id", "PHONE01")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(lab.host.device_ids(&lab.alice), vec!["LAPTOP02", "PHONE01"]);

    let r = b
        .post(
            "account/sign-out",
            &[("csrf", &csrf), ("device_id", "PHONE01")],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(lab.host.device_ids(&lab.alice), vec!["LAPTOP02"]);
    assert!(
        lab.host
            .whoami(t["access_token"].as_str().unwrap())
            .is_none()
    );

    let list = b.get("account/sessions").await;
    assert!(list.body.contains("LAPTOP02"));
    assert!(!list.body.contains("PHONE01"));
}

#[tokio::test]
async fn actions_lead_to_their_pages() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    for (query, page) in [
        ("action=org.matrix.profile", "/account/profile"),
        ("action=org.matrix.devices_list", "/account/sessions"),
        (
            "action=org.matrix.device_view&device_id=D1",
            "/account/session?device_id=D1",
        ),
        ("action=org.matrix.device_view", "/account/sessions"),
        (
            "action=org.matrix.device_delete&device_id=a/b",
            "/account/sign-out?device_id=a%2Fb",
        ),
        (
            "action=org.matrix.device_delete&device_id=",
            "/account/sessions",
        ),
        (
            "action=org.matrix.cross_signing_reset",
            "/account/cross-signing",
        ),
    ] {
        let r = b.get(&format!("account/?{query}")).await;
        assert!(r.location().ends_with(page), "{query}: {}", r.location());
    }
    let r = b.get("account/?action=org.example.unknown").await;
    assert_eq!(r.status, StatusCode::OK);
    let r = b.get("account/session?device_id=NOSUCH").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn deactivate_ends_browser_and_device_sessions_and_passes_erasure_choice() {
    for erase in [false, true] {
        let lab = Lab::new().await;
        lab.host
            .set_display_name(&lab.alice, Some("Alice"))
            .await
            .unwrap();
        let client_id = lab.register_web().await;
        let tokens = lab.sign_in(&client_id, "PHONE").await;
        let mut other = signed_in_browser(&lab).await;
        let mut browser = lab.browser();
        let r = browser
            .get("account/?action=org.matrix.account_deactivate")
            .await;
        assert!(r.location().ends_with("/account/deactivate"));
        let r = browser.get(&r.location()).await;
        assert!(r.location().ends_with("/login?next=account:deactivate"));
        let r = browser.login(&r.location(), "alice", PASSWORD).await;
        assert!(r.location().ends_with("/account/deactivate"));
        let page = browser.get(&r.location()).await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(page.body.contains(&lab.alice));
        assert!(page.body.contains("name=\"erase\" value=\"1\""));
        assert!(!page.body.contains("name=\"erase\" value=\"1\" checked"));
        let csrf = form_csrf(&page, "account/deactivate");
        let r = browser
            .post("account/deactivate", &[("password", PASSWORD)])
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        let r = browser
            .post(
                "account/deactivate",
                &[("csrf", &csrf), ("password", "wrong")],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert_eq!(lab.host.device_ids(&lab.alice), ["PHONE"]);
        let mut form = vec![("csrf", csrf.as_str()), ("password", PASSWORD)];
        if erase {
            form.push(("erase", "1"));
        }
        let r = browser.post("account/deactivate", &form).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.contains("Account deactivated"));
        assert!(lab.host.user(&lab.alice).await.unwrap().is_none());
        assert_eq!(
            lab.host.localpart_available("alice").await.unwrap(),
            lithostroton::Availability::Taken
        );
        assert!(lab.host.device_ids(&lab.alice).is_empty());
        assert!(
            lab.host
                .whoami(tokens["access_token"].as_str().unwrap())
                .is_none()
        );
        assert!(
            lab.host
                .refresh_session(tokens["refresh_token"].as_str().unwrap())
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(lab.host.display_name(&lab.alice).is_none(), erase);
        for b in [&mut browser, &mut other] {
            assert!(b.get("account/").await.location().contains("/login?"));
        }
    }
}

#[tokio::test]
async fn deactivation_is_not_offered_without_the_host_capability() {
    let lab = Lab::with_host(|_| {}, |host| host.disable_account_deactivation()).await;
    let m = lab.metadata().await;
    assert!(
        !m["account_management_actions_supported"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "org.matrix.account_deactivate"),
        "{m}"
    );
    let mut b = signed_in_browser(&lab).await;
    let overview = b.get("account/").await;
    assert_eq!(overview.status, StatusCode::OK);
    assert!(!overview.body.contains("account/deactivate"));
    let r = b.get("account/?action=org.matrix.account_deactivate").await;
    assert_eq!(r.status, StatusCode::OK, "the overview");
    assert!(!r.body.contains("account/deactivate"));
    assert_eq!(
        b.get("account/deactivate").await.status,
        StatusCode::NOT_FOUND
    );
    let r = b
        .post("account/deactivate", &[("password", PASSWORD)])
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert!(lab.host.user(&lab.alice).await.unwrap().is_some());
}

#[tokio::test]
async fn deactivation_password_shares_the_password_rate_limits() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/deactivate").await;
    let csrf = form_csrf(&page, "account/deactivate");
    // the sign-in used one of alice's five
    for _ in 0..4 {
        let r = b
            .post(
                "account/deactivate",
                &[("csrf", &csrf), ("password", "wrong")],
            )
            .await;
        assert!(r.body.contains("That password is not right."), "{}", r.body);
    }
    let r = b
        .post(
            "account/deactivate",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("Too many attempts"), "{}", r.body);
    assert!(lab.host.user(&lab.alice).await.unwrap().is_some());
    // the sign-in form counts the same guesses, from any address
    let mut other = lab.browser();
    other.ip = "198.51.100.7".into();
    let r = other.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
}

/// A device asks for a code and the user of the signed-in browser allows it. Returns the
/// device code to poll with.
async fn allow_device(lab: &Lab, b: &mut Browser<'_>, client: &str, device: &str) -> String {
    let d = lab
        .post_form(
            "oauth2/device",
            &[("client_id", client), ("scope", &scope(device))],
        )
        .await
        .json();
    let link = d["verification_uri_complete"].as_str().unwrap();
    let mut page = b.get(link).await;
    if page.status == StatusCode::SEE_OTHER {
        b.login(&page.location(), "alice", PASSWORD).await;
        page = b.get(link).await;
    }
    let form = page
        .body
        .split(&format!("action=\"{PREFIX}/link\""))
        .nth(1)
        .unwrap();
    let (csrf, user_code) = (
        hidden_in(form, "csrf").unwrap(),
        hidden_in(form, "code").unwrap(),
    );
    let answer = [
        ("csrf", csrf.as_str()),
        ("code", &user_code),
        ("action", "allow"),
    ];
    let r = b.post("link", &answer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    d["device_code"].as_str().unwrap().to_owned()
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
async fn deactivation_ends_pending_grants_and_a_repeat_is_harmless() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    // a code the client has not exchanged yet, and a device the user allowed that has not
    // polled yet
    let mut app = signed_in_browser(&lab).await;
    let pkce = Pkce::new();
    let code = app
        .authorize_and_allow(&AuthParams::new(&client, "LAPTOP", &pkce))
        .await;
    let device_code = allow_device(&lab, &mut app, &client, "PHONE").await;

    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/deactivate").await;
    let csrf = form_csrf(&page, "account/deactivate");
    let signed_in = b.cookies.clone();
    let form = [("csrf", csrf.as_str()), ("password", PASSWORD)];
    let r = b.post("account/deactivate", &form).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    let r = poll(&lab, &client, &device_code).await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
    assert!(lab.host.device_ids(&lab.alice).is_empty());

    // the same form again, with the cookie from before: the session is gone
    b.cookies = signed_in;
    let r = b.post("account/deactivate", &form).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(r.location().contains("/login?"), "{}", r.location());
    // and a host asked twice, as by two posts at once, keeps the account deactivated
    lab.host
        .deactivate_account(&lab.alice, false)
        .await
        .unwrap();
    assert!(lab.host.user(&lab.alice).await.unwrap().is_none());
    assert_eq!(
        lab.host.localpart_available("alice").await.unwrap(),
        lithostroton::Availability::Taken
    );
}

#[tokio::test]
async fn display_name() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/profile").await;
    let csrf = form_csrf(&page, "account/profile");
    let r = b
        .post(
            "account/profile",
            &[("csrf", &csrf), ("displayname", "  Alice A.  ")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("value=\"Alice A.\""));
    assert_eq!(
        lab.host.display_name(&lab.alice).as_deref(),
        Some("Alice A.")
    );
    let r = b
        .post(
            "account/profile",
            &[("csrf", &csrf), ("displayname", "a\u{7}b")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = b
        .post("account/profile", &[("csrf", &csrf), ("displayname", "")])
        .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(lab.host.display_name(&lab.alice), None);
    let r = b
        .post("account/profile", &[("displayname", "No Token")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(lab.host.display_name(&lab.alice), None);
}

async fn change(b: &mut Browser<'_>, csrf: &str, current: &str, new: &str, new2: &str) -> Resp {
    b.post(
        "account/password",
        &[
            ("csrf", csrf),
            ("current", current),
            ("new", new),
            ("new2", new2),
        ],
    )
    .await
}

#[tokio::test]
async fn password_change() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/password").await;
    let csrf = form_csrf(&page, "account/password");
    let r = change(&mut b, &csrf, "wrong", "new password 1", "new password 1").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("not right"));
    let r = change(&mut b, &csrf, PASSWORD, "new password 1", "new password 2").await;
    assert!(r.body.contains("not the same"));
    let r = change(&mut b, &csrf, PASSWORD, "short", "short").await;
    assert!(
        r.body.contains("at least 8"),
        "the host's refusal is shown: {}",
        r.body
    );
    let r = change(&mut b, &csrf, PASSWORD, "new password 1", "new password 1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        lab.host
            .check_password("alice", "new password 1")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        lab.host
            .check_password("alice", PASSWORD)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn cross_signing_reset_needs_the_password() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/cross-signing").await;
    assert!(
        page.body.contains("did not just ask"),
        "a warning against being talked into it"
    );
    let csrf = form_csrf(&page, "account/cross-signing");
    let r = b
        .post("account/cross-signing", &[("password", PASSWORD)])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = b
        .post(
            "account/cross-signing",
            &[("csrf", &csrf), ("password", "wrong")],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(!lab.host.cross_signing_reset_allowed(&lab.alice));
    let r = b
        .post(
            "account/cross-signing",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(lab.host.cross_signing_reset_allowed(&lab.alice));
}

#[tokio::test]
async fn password_confirmation_is_rate_limited() {
    let lab = Lab::new().await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/cross-signing").await;
    let csrf = form_csrf(&page, "account/cross-signing");
    // the sign-in used one of alice's five
    for _ in 0..4 {
        b.post(
            "account/cross-signing",
            &[("csrf", &csrf), ("password", "wrong")],
        )
        .await;
    }
    let r = b
        .post(
            "account/cross-signing",
            &[("csrf", &csrf), ("password", PASSWORD)],
        )
        .await;
    assert!(r.body.contains("Too many attempts"), "{}", r.body);
    assert!(!lab.host.cross_signing_reset_allowed(&lab.alice));
}

#[tokio::test]
async fn a_password_change_signs_other_browsers_out() {
    let lab = Lab::new().await;
    let mut other = signed_in_browser(&lab).await;
    let client = lab.register_web().await;
    let pkce = Pkce::new();
    let pending = other
        .authorize_and_allow(&AuthParams::new(&client, "PENDING", &pkce))
        .await;
    other.ip = "198.51.100.7".into();
    // The test clock stays still, including during revocation.
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/password").await;
    let csrf = form_csrf(&page, "account/password");
    let r = change(&mut b, &csrf, PASSWORD, "new password 1", "new password 1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        b.get("account/").await.status,
        StatusCode::OK,
        "this browser stays"
    );
    let r = other.get("account/").await;
    assert_eq!(
        r.status,
        StatusCode::SEE_OTHER,
        "the other browser is signed out"
    );
    assert!(r.location().contains("/login?"));
    let exchange = exchange(&lab, &pending, &client, WEB_REDIRECT, &pkce.verifier).await;
    assert_oauth_error(&exchange, StatusCode::BAD_REQUEST, "invalid_grant");
    // and signing in again there works, with the new password
    let r = other
        .login("login?next=account", "alice", "new password 1")
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(other.get("account/").await.status, StatusCode::OK);
}

/// A password changed at the homeserver itself, through its own API or by an administrator:
/// these pages hear of it only from the credential version, with or without email.
#[tokio::test]
async fn a_password_changed_elsewhere_ends_browsers_and_what_they_allowed() {
    for email in [false, true] {
        let lab = Lab::new().await;
        if email {
            lab.host.enable_account_email();
        }
        let client = lab.register_web().await;
        let mut b = signed_in_browser(&lab).await;
        let mut kept = lab.browser();
        lab.host.add_user("bob", PASSWORD);
        let r = kept.login("login?next=account", "bob", PASSWORD).await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        let pkce = Pkce::new();
        let code = b
            .authorize_and_allow(&AuthParams::new(&client, "LAPTOP", &pkce))
            .await;
        let device_code = allow_device(&lab, &mut b, &client, "PHONE").await;
        assert_eq!(b.get("account/").await.status, StatusCode::OK);

        // even to the same password
        lab.host.set_password(&lab.alice, PASSWORD).await.unwrap();
        let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
        assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
        let r = poll(&lab, &client, &device_code).await;
        assert_oauth_error(&r, StatusCode::BAD_REQUEST, "invalid_grant");
        assert!(lab.host.device_ids(&lab.alice).is_empty());
        let r = b.get("account/").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert!(r.location().contains("/login?"), "{}", r.location());
        // and the browser cannot allow another app
        let r = b
            .get(&AuthParams::new(&client, "TABLET", &Pkce::new()).url())
            .await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert!(r.location().contains("/login?"), "{}", r.location());

        // another user's browser stays, and a new sign-in works
        assert_eq!(kept.get("account/").await.status, StatusCode::OK);
        let mut b = signed_in_browser(&lab).await;
        let code = b
            .authorize_and_allow(&AuthParams::new(&client, "LAPTOP", &pkce))
            .await;
        let r = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    }
}

#[tokio::test]
async fn a_password_change_during_sign_in_signs_that_browser_out() {
    let (lab, host) = Lab::with_wrapped_host(|_| {}).await;
    host.aliases
        .lock()
        .unwrap()
        .insert("ally".into(), "alice".into());

    let change_after_check = |new: &str| {
        *host.change_password_after_check.lock().unwrap() = Some(new.to_owned());
    };

    // the host checks the old password, then the password changes before the session starts
    change_after_check("new password 1");
    let mut b = lab.browser();
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = b.get("account/").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "signed out by the change");
    assert!(r.location().contains("/login?"));

    // a name the host knows as another user ID: only a check after reading that account's
    // generation counts
    change_after_check("new password 2");
    let mut b = lab.browser();
    let r = b
        .login("login?next=account", "ally", "new password 1")
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("Wrong username or password"));

    // without a change, both names sign in
    for name in ["ally", "alice"] {
        let mut b = lab.browser();
        let r = b.login("login?next=account", name, "new password 2").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert_eq!(b.get("account/").await.status, StatusCode::OK, "{name}");
    }
}

#[tokio::test]
async fn of_two_password_changes_at_once_the_last_one_counts() {
    for sign_out in [false, true] {
        let (lab, host) = Lab::with_wrapped_host(|_| {}).await;
        let client = lab.register_web().await;
        let mut b = lab.browser();
        b.sign_app_in(&client, "LAPTOP").await;
        let page = b.get("account/password").await;
        let csrf = form_csrf(&page, "account/password");
        // this browser's change is done, and another's follows before the answer
        *host.change_password_after_change.lock().unwrap() = Some("the last one".into());
        let mut fields = vec![
            ("csrf", &*csrf),
            ("current", PASSWORD),
            ("new", "the first one"),
            ("new2", "the first one"),
        ];
        if sign_out {
            fields.push(("sign_out", "1"));
        }
        let r = b.post("account/password", &fields).await;
        assert_eq!(b.get("account/").await.status, StatusCode::SEE_OTHER);
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
        assert!(r.location().ends_with("/login?next=account:password"));
        assert_eq!(lab.host.device_ids(&lab.alice).is_empty(), sign_out);
        let r = b.login("login", "alice", "the last one").await;
        assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    }
}

#[tokio::test]
async fn a_password_change_can_sign_every_session_out() {
    let lab = Lab::new().await;
    let client_id = lab.register_web().await;
    let phone = lab.sign_in(&client_id, "PHONE01").await;
    lab.sign_in(&client_id, "LAPTOP02").await;
    let mut b = signed_in_browser(&lab).await;
    let page = b.get("account/password").await;
    assert!(
        page.body.contains("name=\"sign_out\" value=\"1\" checked"),
        "ticked by default"
    );
    let csrf = form_csrf(&page, "account/password");

    // not ticked (an unticked box is not sent): the sessions stay
    let r = change(&mut b, &csrf, PASSWORD, "new password 1", "new password 1").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(lab.host.device_ids(&lab.alice), vec!["LAPTOP02", "PHONE01"]);

    // a refused change keeps the box as it was
    let r = b
        .post(
            "account/password",
            &[
                ("csrf", &csrf),
                ("current", "wrong"),
                ("new", "new password 2"),
                ("new2", "new password 2"),
                ("sign_out", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("value=\"1\" checked"));
    assert_eq!(lab.host.device_ids(&lab.alice).len(), 2);

    // ticked: every session ends (a minute later: alice's password was checked five times)
    lab.clock.advance(std::time::Duration::from_secs(60));
    let page = b.get("account/password").await;
    let csrf = form_csrf(&page, "account/password");
    let r = b
        .post(
            "account/password",
            &[
                ("csrf", &csrf),
                ("current", "new password 1"),
                ("new", "new password 2"),
                ("new2", "new password 2"),
                ("sign_out", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.contains("All your 2 sessions are signed out"),
        "{}",
        r.body
    );
    assert!(lab.host.device_ids(&lab.alice).is_empty());
    assert!(
        lab.host
            .whoami(phone["access_token"].as_str().unwrap())
            .is_none()
    );
    // the account page itself stays signed in
    assert_eq!(b.get("account/").await.status, StatusCode::OK);
}
