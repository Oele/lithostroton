//! How long a browser stays signed in to these pages: as long as the account's devices that it
//! knew of. And when it may let another app in without a new sign-in.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::time::Duration;

use common::*;
use http::StatusCode;
use lithostroton::{Host, NewSession, Store};
use serde_json::Value;

/// A device that signed in at the homeserver itself, with the password.
async fn password_login(lab: &Lab, device_id: &str) {
    let user = lab.host.user(&lab.alice).await.unwrap().unwrap();
    let new = NewSession {
        user_id: user.user_id,
        device_id: device_id.to_owned(),
        client_id: "none".to_owned(),
        client_name: None,
        scope: scope(device_id),
        credential_version: user.credential_version,
    };
    lab.host.create_session(new).await.unwrap();
}

async fn end(lab: &Lab, device_id: &str) {
    lab.host.end_session(&lab.alice, device_id).await.unwrap();
}

/// A device that waits for an answer: the page with its code, and the code it polls with.
async fn waiting_device(lab: &Lab, client: &str) -> (String, String) {
    let fields = [("client_id", client), ("scope", &scope("PHONE"))];
    let r = lab.post_form("oauth2/device", &fields).await.json();
    let field = |name: &str| r[name].as_str().unwrap().to_owned();
    (field("verification_uri_complete"), field("device_code"))
}

/// Whether the browser may let an app in, and a device, without signing in.
async fn may_allow(lab: &Lab, b: &mut Browser<'_>, client: &str) -> bool {
    let request = AuthParams::new(client, "OTHER", &Pkce::new()).url();
    let to = b.get(&request).await.location();
    let (link, _) = waiting_device(lab, client).await;
    let page = b.get(&link).await;
    let asked = to.contains("/login?next=authorize:");
    assert_eq!(asked, !to.contains("/consent?req="), "{to}");
    assert_eq!(asked, page.status == StatusCode::SEE_OTHER, "{}", page.body);
    if asked {
        // nor by asking for the page after the sign-in itself
        let req = to.rsplit(':').next().unwrap();
        let r = b.get(&format!("consent?req={req}")).await;
        assert_eq!(r.location(), to);
        assert!(page.location().contains("/login?next=link:"));
    }
    !asked
}

async fn signed_in(b: &mut Browser<'_>) -> bool {
    let r = b.get("account/").await;
    if r.status == StatusCode::OK {
        return true;
    }
    assert!(r.location().contains("/login?"), "{}", r.location());
    false
}

#[tokio::test]
async fn an_app_that_signs_out_signs_the_browser_out() {
    for revoked in [false, true] {
        let lab = Lab::new().await;
        let client = lab.register_web().await;
        let mut b = lab.browser();
        let tokens = b.sign_app_in(&client, "LAPTOP").await;
        assert!(signed_in(&mut b).await);
        assert!(may_allow(&lab, &mut b, &client).await);
        let params = AuthParams::new(&client, "OTHER", &Pkce::new());
        let open = b.authorize_to_consent(&params).await;

        if revoked {
            let token = tokens["access_token"].as_str().unwrap();
            let r = lab.post_form("oauth2/revoke", &[("token", token)]).await;
            assert_eq!(r.status, StatusCode::OK);
        } else {
            end(&lab, "LAPTOP").await;
        }
        // a page that was open before does not let anything in either
        let r = b.answer_consent(&open, "allow").await;
        assert!(r.location().contains("/login?next="), "{}", r.location());
        assert!(!signed_in(&mut b).await);
        assert!(!may_allow(&lab, &mut b, &client).await);
        assert!(lab.host.device_ids(&lab.alice).is_empty());
        // and it works again after signing in
        b.sign_app_in(&client, "LAPTOP").await;
        assert!(signed_in(&mut b).await);
    }
}

#[tokio::test]
async fn an_app_that_is_never_followed_by_a_page_counts() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    end(&lab, "LAPTOP").await;
    assert!(!may_allow(&lab, &mut b, &client).await);
    assert!(!signed_in(&mut b).await);
}

#[tokio::test]
async fn an_app_that_signed_in_by_itself_counts_too() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;

    // it was there when the browser signed in, as when it opened the account page
    password_login(&lab, "LAPTOP").await;
    let mut b = lab.browser();
    b.login("login", "alice", PASSWORD).await;
    assert!(signed_in(&mut b).await);
    end(&lab, "LAPTOP").await;
    assert!(!signed_in(&mut b).await);
    assert!(!may_allow(&lab, &mut b, &client).await);

    // it came later, and a page was opened since
    b.login("login", "alice", PASSWORD).await;
    password_login(&lab, "LAPTOP").await;
    assert!(signed_in(&mut b).await);
    end(&lab, "LAPTOP").await;
    assert!(!signed_in(&mut b).await);

    // the browser let another app in before, which signed out
    b.sign_app_in(&client, "FIRST").await;
    end(&lab, "FIRST").await;
    password_login(&lab, "LAPTOP").await;
    end(&lab, "LAPTOP").await;
    assert!(!may_allow(&lab, &mut b, &client).await);
    assert!(!signed_in(&mut b).await);
}

#[tokio::test]
async fn a_browser_that_let_no_app_in_asks_for_each_one() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    // an app that comes and goes without the browser ever knowing it
    password_login(&lab, "PHONE").await;
    let mut b = lab.browser();
    b.login("login", "alice", PASSWORD).await;
    password_login(&lab, "LAPTOP").await;
    end(&lab, "LAPTOP").await;
    assert!(!may_allow(&lab, &mut b, &client).await);
    assert!(signed_in(&mut b).await);

    // a sign-in is for one request
    let params = AuthParams::new(&client, "WEB", &Pkce::new());
    let page = b.authorize_to_consent(&params).await;
    assert!(!may_allow(&lab, &mut b, &client).await);
    let r = b.answer_consent(&page, "deny").await;
    assert_eq!(callback_params(&r.location())["error"], "access_denied");

    // or for one device, which is not beside the browser once it is signed in
    let (link, device_code) = waiting_device(&lab, &client).await;
    let r = b.get(&link).await;
    let r = b.login(&r.location(), "alice", PASSWORD).await;
    let page = b.get(&r.location()).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let answer = form_values(&page.body, "link", "allow");
    let answer: Vec<_> = answer.iter().map(|(n, v)| (&**n, &**v)).collect();
    let r = b.post("link", &answer).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let fields = [
        ("client_id", &*client),
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", &device_code),
    ];
    let r = lab.token(&fields).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(!may_allow(&lab, &mut b, &client).await);
    let answer: Vec<_> = answer
        .into_iter()
        .map(|(n, v)| (n, if n == "code" { "BBBBBBBB" } else { v }))
        .collect();
    let r = b.post("link", &answer).await;
    assert!(r.location().contains("/login?next=link:BBBBBBBB"));
}

#[tokio::test]
async fn sessions_signed_out_on_the_pages_leave_the_browser_signed_in() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    lab.sign_in(&client, "TABLET").await;
    let mut other = lab.browser();
    other.login("login", "alice", PASSWORD).await;

    let sign_out = async |b: &mut Browser<'_>, device: &str| {
        let path = format!("account/sign-out?device_id={device}");
        let page = b.get(&path).await;
        let fields = form_values(&page.body, "account/sign-out", "device_id");
        let fields: Vec<_> = fields.iter().map(|(n, v)| (&**n, &**v)).collect();
        let r = b.post("account/sign-out", &fields).await;
        assert!(r.location().ends_with("/account/sessions"), "{}", r.body);
    };
    sign_out(&mut b, "TABLET").await;
    assert_eq!(lab.host.device_ids(&lab.alice), ["LAPTOP"]);
    assert!(signed_in(&mut b).await);
    assert!(may_allow(&lab, &mut b, &client).await);
    // not the other browser: the tablet may have been beside it
    assert!(!signed_in(&mut other).await);

    // without its own app, the browser asks before it lets another in, also on a page that
    // was open before
    let params = AuthParams::new(&client, "OTHER", &Pkce::new());
    let open = b.authorize_to_consent(&params).await;
    sign_out(&mut b, "LAPTOP").await;
    assert!(signed_in(&mut b).await);
    let r = b.answer_consent(&open, "allow").await;
    assert!(r.location().contains("/login?next=authorize:"));
    assert!(!may_allow(&lab, &mut b, &client).await);
}

#[tokio::test]
async fn a_password_change_keeps_what_the_browser_let_in() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    for (old, new, sign_out) in [
        (PASSWORD, "password 1", false),
        ("password 1", "password 2", true),
    ] {
        let page = b.get("account/password").await;
        let csrf = form_values(&page.body, "account/password", "new2")
            .into_iter()
            .find(|(n, _)| n == "csrf")
            .unwrap()
            .1;
        let mut fields = vec![
            ("csrf", &*csrf),
            ("current", old),
            ("new", new),
            ("new2", new),
        ];
        if sign_out {
            fields.push(("sign_out", "1"));
        }
        let r = b.post("account/password", &fields).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert_eq!(lab.host.device_ids(&lab.alice).is_empty(), sign_out);
        assert!(signed_in(&mut b).await);
        assert_eq!(may_allow(&lab, &mut b, &client).await, !sign_out);
    }
}

#[tokio::test]
async fn sessions_that_an_older_version_stored_are_over() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    let key = &lab.store.keys("browser_session")[0];
    let raw = lab
        .store
        .get("browser_session", key)
        .await
        .unwrap()
        .unwrap();
    let mut session: Value = serde_json::from_slice(&raw).unwrap();
    session.as_object_mut().unwrap().remove("devices").unwrap();
    let old = serde_json::to_vec(&session).unwrap();
    let kept = lab.store.replace("browser_session", key, &raw, &old, None);
    assert!(kept.await.unwrap());
    assert!(!signed_in(&mut b).await);
    assert_eq!(lab.store.count("browser_session"), 0);
}

#[tokio::test]
async fn an_app_that_replaces_its_dehydrated_device_signs_no_browser_out() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    for id in ["RESERVE1", "RESERVE2"] {
        lab.host.set_dehydrated_device(&lab.alice, id);
        assert_eq!(lab.host.device_ids(&lab.alice), ["LAPTOP", id]);
        assert!(signed_in(&mut b).await);
        assert!(may_allow(&lab, &mut b, &client).await);
    }

    // the pages say what it is, and can remove it
    let page = b.get("account/sessions").await;
    assert_eq!(page.body.matches("Reserve device").count(), 1);
    assert_eq!(page.body.matches("This is not a session.").count(), 1);
    assert!(!page.body.contains("Dehydrated"), "{}", page.body);
    let page = b.get("account/sign-out?device_id=RESERVE2").await;
    assert!(page.body.contains("<h1>Remove the reserve device?</h1>"));
    let fields = form_values(&page.body, "account/sign-out", "device_id");
    let fields: Vec<_> = fields.iter().map(|(n, v)| (&**n, &**v)).collect();
    b.post("account/sign-out", &fields).await;
    assert_eq!(lab.host.device_ids(&lab.alice), ["LAPTOP"]);
    assert!(signed_in(&mut b).await);

    // it goes with all sessions, but is not counted as one
    lab.host.set_dehydrated_device(&lab.alice, "RESERVE3");
    assert!(signed_in(&mut b).await);
    let page = b.get("account/password").await;
    let csrf = form_values(&page.body, "account/password", "new2")
        .into_iter()
        .find(|(n, _)| n == "csrf")
        .unwrap()
        .1;
    let fields = [
        ("csrf", &*csrf),
        ("current", PASSWORD),
        ("new", "password 1"),
        ("new2", "password 1"),
        ("sign_out", "1"),
    ];
    let r = b.post("account/password", &fields).await;
    assert!(r.body.contains("Your one session is signed out."));
    assert!(lab.host.device_ids(&lab.alice).is_empty());
}

#[tokio::test]
async fn a_browser_without_an_app_is_signed_in_for_an_hour() {
    const HOUR: Duration = Duration::from_secs(3600);
    const SECOND: Duration = Duration::from_secs(1);
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.login("login", "alice", PASSWORD).await;
    lab.clock.advance(HOUR - SECOND);
    // what is written to the session meanwhile makes it no longer
    password_login(&lab, "PHONE").await;
    assert!(signed_in(&mut b).await);
    lab.clock.advance(SECOND);
    assert!(!signed_in(&mut b).await);

    // with an app it lasts, until the user signs that out on the pages
    b.sign_app_in(&client, "LAPTOP").await;
    lab.clock.advance(HOUR);
    assert!(signed_in(&mut b).await);
    let page = b.get("account/sign-out?device_id=LAPTOP").await;
    let fields = form_values(&page.body, "account/sign-out", "device_id");
    let fields: Vec<_> = fields.iter().map(|(n, v)| (&**n, &**v)).collect();
    let r = b.post("account/sign-out", &fields).await;
    assert!(r.location().ends_with("/account/sessions"), "{}", r.body);
    assert_eq!(lab.host.device_ids(&lab.alice), ["PHONE"]);
    assert!(!signed_in(&mut b).await);
}

#[tokio::test]
async fn a_device_that_becomes_a_dehydrated_one_is_gone() {
    let lab = Lab::new().await;
    let client = lab.register_web().await;
    let mut b = lab.browser();
    b.sign_app_in(&client, "LAPTOP").await;
    assert!(signed_in(&mut b).await);
    lab.host.set_dehydrated_device(&lab.alice, "LAPTOP");
    assert!(!signed_in(&mut b).await);
    // and one that someone signs in as is a session like any other
    b.login("login", "alice", PASSWORD).await;
    password_login(&lab, "LAPTOP").await;
    assert!(signed_in(&mut b).await);
    end(&lab, "LAPTOP").await;
    assert!(!signed_in(&mut b).await);
}
