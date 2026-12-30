//! The language of the pages: what the browser asks for, on every page and in the words the
//! homeserver adds; and what a user reads who has just created an account.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use common::*;
use http::StatusCode;
use serde_json::{Value, json};

const DUTCH: &str = "nl-NL,nl;q=0.9,en-US;q=0.8,en;q=0.7";

fn dutch(lab: &Lab) -> Browser<'_> {
    let mut b = lab.browser();
    b.languages = DUTCH.to_owned();
    b
}

fn assert_language(page: &Resp, lang: &str) {
    assert!(
        page.body
            .starts_with(&format!("<!doctype html>\n<html lang=\"{lang}\">")),
        "{}",
        page.body
    );
    assert_eq!(page.header("content-language").as_deref(), Some(lang));
    assert_eq!(page.header("vary").as_deref(), Some("accept-language"));
}

#[tokio::test]
async fn pages_are_in_the_language_the_browser_asks_for() {
    let lab = Lab::new().await;
    let page = dutch(&lab).get("login").await;
    assert_language(&page, "nl");
    assert!(page.body.contains("<h1>Aanmelden bij example.org</h1>"));
    assert!(page.body.contains(">Wachtwoord</label>"));
    assert!(!page.body.contains("Password"), "{}", page.body);

    // the first language that there is; English if there is none, or none is asked for
    for (languages, lang) in [
        ("de-DE,de;q=0.9,nl;q=0.5", "nl"),
        ("de-DE,de;q=0.9", "en"),
        ("en-GB,nl;q=0.9", "en"),
        ("", "en"),
    ] {
        let mut b = lab.browser();
        b.languages = languages.to_owned();
        assert_language(&b.get("login").await, lang);
    }
}

#[tokio::test]
async fn errors_and_account_pages_are_too() {
    let lab = Lab::new().await;
    let mut b = dutch(&lab);
    let page = b.get("nowhere").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert_language(&page, "nl");
    assert!(page.body.contains("<title>Fout: Niet gevonden"));

    let page = b.login("login", "alice", "wrong").await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST);
    assert!(
        page.body
            .contains("De gebruikersnaam of het wachtwoord klopt niet."),
        "{}",
        page.body
    );
    b.login("login", "alice", PASSWORD).await;
    let page = b.get("account/").await;
    assert_language(&page, "nl");
    assert!(page.body.contains("<nav aria-label=\"Account\">"));
    assert!(page.body.contains(">Sessies</a>"));
    assert!(
        page.body
            .contains("Je Matrix-ID is <strong class=\"uri\">@alice:example.org</strong>"),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn what_applications_read_stays_english() {
    let lab = Lab::new().await;
    let r = lab
        .post_form_with(
            "oauth2/token",
            &[("grant_type", "password")],
            &[("accept-language", DUTCH)],
        )
        .await;
    assert_oauth_error(&r, StatusCode::BAD_REQUEST, "unsupported_grant_type");
    assert_eq!(r.header("content-language"), None);
    let english = lab
        .post_form("oauth2/token", &[("grant_type", "password")])
        .await;
    assert_eq!(r.body, english.body);
}

#[tokio::test]
async fn the_homeserver_can_ask_for_the_language_of_the_page() {
    let (lab, host) = Lab::with_wrapped_host(|_| {}).await;
    dutch(&lab).login("login", "alice", PASSWORD).await;
    lab.browser().login("login", "alice", PASSWORD).await;
    assert_eq!(*host.languages.lock().unwrap(), ["nl", "en"]);
    assert_eq!(lithostroton::page_language(), "en");
}

/// Creates an account in the browser for an authorization request, up to its consent page.
async fn register_for(b: &mut Browser<'_>, params: &AuthParams, username: &str) -> Resp {
    let r = b.get(&params.clone().set("prompt", "create").url()).await;
    let form = b.get(&r.location()).await;
    let r = b
        .submit(
            &form,
            "register",
            "username",
            &[
                ("username", username),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    b.get(&r.location()).await
}

#[tokio::test]
async fn a_new_account_is_said_to_exist_before_the_app_is_allowed() {
    let lab = Lab::with(|c| c.registration = true).await;
    let client_id = lab.register_web().await;
    let pkce = Pkce::new();
    let created = |user: &str| {
        format!("Your account <strong class=\"uri\">@{user}:example.org</strong> has been created.")
    };

    let mut b = lab.browser();
    let first = AuthParams::new(&client_id, "DEV1", &pkce);
    let page = register_for(&mut b, &first, "anna").await;
    assert!(page.body.contains(&created("anna")), "{}", page.body);
    assert!(
        page.body
            .contains("<h1>One more step: sign in to the app</h1>")
    );
    assert!(!page.body.contains("Not you?"), "{}", page.body);
    // the way out is still there, and what it costs; the device ID says nothing to someone
    // without other sessions
    assert!(
        page.body
            .contains("If you did not, choose Cancel: your account stays.")
    );
    assert!(!page.body.contains("DEV1"), "{}", page.body);
    // the user turns the app down: the account stays, and signs in as any other
    let r = b.answer_consent(&page, "deny").await;
    assert_eq!(callback_params(&r.location())["error"], "access_denied");

    // the next request in that browser is not the one the account was created for
    let second = AuthParams::new(&client_id, "DEV2", &pkce);
    let r = b.get(&second.url()).await;
    let r = b.login(&r.location(), "anna", PASSWORD).await;
    let page = b.get(&r.location()).await;
    assert!(
        page.body
            .contains("Signed in as <strong class=\"uri\">@anna:example.org")
    );
    assert!(page.body.contains("<h1>Sign in to this app?</h1>"));
    assert!(page.body.contains("Not you? Sign out"));
    assert!(page.body.contains("DEV2"));
    assert!(!page.body.contains("has been created"), "{}", page.body);
    let r = b.answer_consent(&page, "allow").await;
    assert!(callback_params(&r.location()).contains_key("code"));

    // nor is a sign-in
    let mut b = lab.browser();
    let page = b.authorize_to_consent(&first).await;
    assert!(!page.body.contains("has been created"), "{}", page.body);

    let mut b = dutch(&lab);
    let page = register_for(&mut b, &first, "bram").await;
    assert_language(&page, "nl");
    assert!(
        page.body
            .contains("Je account <strong class=\"uri\">@bram:example.org</strong> is gemaakt."),
        "{}",
        page.body
    );
}

#[tokio::test]
async fn the_pages_before_the_consent_page_say_whose_they_are_and_where_they_lead() {
    let lab = Lab::with(|c| c.registration = true).await;
    let native = |name: Value, redirect: &str| {
        let mut meta = web_client();
        meta["application_type"] = json!("native");
        meta["redirect_uris"] = json!([redirect]);
        meta["client_name"] = name;
        meta
    };
    for (meta, redirect, app) in [
        (
            web_client(),
            WEB_REDIRECT,
            "<strong><bdi>Test Client</bdi></strong> (<span class=\"uri\">app.example.com</span>)",
        ),
        // the website of an app on the user's own device is only what it says itself
        (
            native(json!("<b>Bank</b>"), "http://127.0.0.1/cb"),
            "http://127.0.0.1:5000/cb",
            "<strong><bdi>&lt;b&gt;Bank&lt;/b&gt;</bdi></strong> \
             (<span class=\"uri\">an app on this device</span>)",
        ),
        // its own scheme belongs to its website
        (
            native(Value::Null, "com.example:/cb"),
            "com.example:/cb",
            "<span class=\"uri\">example.com</span>",
        ),
    ] {
        let client_id = lab.register(meta).await;
        let params =
            AuthParams::new(&client_id, "DEV1", &Pkce::new()).set("redirect_uri", redirect);
        let back = format!("When you are done, you go back to {app}.</p>");
        let mut b = lab.browser();
        let login = b_location(&mut b, &params).await;
        let login = b.get(&login).await;
        assert!(
            login.body.contains(&format!(
                "This is a page of example.org, the server that your account is on. {back}"
            )),
            "{}",
            login.body
        );
        let register = b_location(&mut b, &params.clone().set("prompt", "create")).await;
        let register = b.get(&register).await;
        assert!(
            register.body.contains(&format!(
                "This is a page of example.org, the server that your account will be on. {back}"
            )),
            "{}",
            register.body
        );
        // and still after an error
        let r = b
            .submit(
                &login,
                "login",
                "username",
                &[("username", "alice"), ("password", "no")],
            )
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
        assert!(r.body.contains(&back), "{}", r.body);
    }
    // the account pages have no app to go back to
    for page in ["login", "register"] {
        let r = lab.browser().get(page).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(!r.body.contains("go back to"), "{}", r.body);
    }
}

/// Where an authorization request sends the browser.
async fn b_location(b: &mut Browser<'_>, params: &AuthParams) -> String {
    b.get(&params.url()).await.location()
}

#[tokio::test]
async fn a_taken_username_is_named() {
    let lab = Lab::with(|c| c.registration = true).await;
    let mut b = dutch(&lab);
    let form = b.get("register").await;
    let r = b
        .submit(
            &form,
            "register",
            "username",
            &[
                ("username", "@Alice:example.org"),
                ("password", PASSWORD),
                ("password2", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(
        r.body
            .contains("De gebruikersnaam alice is al bezet. Kies een andere."),
        "{}",
        r.body
    );
}
