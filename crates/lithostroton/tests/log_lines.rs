//! What apps and browsers send is quoted in the log, or refused: each event stays on its own
//! line. In a test binary of its own, so that the log subscriber is the global one and sees
//! every event.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::{
    io::Write,
    sync::{Arc, Mutex},
};

use common::*;
use http::StatusCode;
use serde_json::{Value, json};

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

/// A line break and an escape character, and what would then stand at the start of a line.
const BREAK: &str = "\n\u{1b}[2m2026-01-01T00:00:00Z DEBUG some::module: text";

#[tokio::test]
async fn each_event_stays_on_its_own_line() {
    let log = Captured::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    let check = |what: &str| {
        let said = log.take();
        assert!(!said.contains('\u{1b}'), "{what}: {said:?}");
        assert!(
            !said.lines().any(|l| l.starts_with("2026-01-01")),
            "{what}: {said}"
        );
        said
    };

    let lab = Lab::new().await;
    let client = lab.register_web().await;
    assert!(check("a client").contains("client registered"));

    // each field of a registration
    let whole = json!({
        "client_uri": "https://app.example/",
        "client_name": "App",
        "logo_uri": "https://app.example/logo.png",
        "tos_uri": "https://app.example/tos",
        "policy_uri": "https://app.example/policy",
        "redirect_uris": ["https://app.example/callback"],
        "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"],
        "token_endpoint_auth_method": "none",
        "application_type": "web",
        "contacts": "nobody",
    });
    let r = lab.post_json("oauth2/registration", &whole).await;
    assert_eq!(r.status, StatusCode::CREATED, "{}", r.body);
    check("a whole registration");
    for field in whole.as_object().unwrap().keys() {
        let mut body = whole.clone();
        body[field] = match &whole[field] {
            Value::Array(items) => json!([format!("{}{BREAK}", items[0].as_str().unwrap())]),
            value => json!(format!("{}{BREAK}", value.as_str().unwrap())),
        };
        let r = lab.post_json("oauth2/registration", &body).await;
        check(field);
        if field != "contacts" {
            assert_eq!(r.status, StatusCode::BAD_REQUEST, "{field}: {}", r.body);
        }
    }

    // the forms of the endpoints for apps: each field, beside good ones
    let scope = scope("DEVICE1");
    let forms: [(&str, &[(&str, &str)]); 4] = [
        (
            "oauth2/token",
            &[
                ("grant_type", "authorization_code"),
                ("client_id", &client),
                ("code", "abc"),
                ("redirect_uri", WEB_REDIRECT),
                ("code_verifier", "abc"),
            ],
        ),
        (
            "oauth2/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", &client),
                ("refresh_token", "abc"),
            ],
        ),
        (
            "oauth2/device",
            &[("client_id", &client), ("scope", &scope)],
        ),
        ("oauth2/revoke", &[("client_id", &client), ("token", "abc")]),
    ];
    for (path, form) in forms {
        for changed in 0..form.len() {
            let values: Vec<String> = form
                .iter()
                .enumerate()
                .map(|(i, (_, v))| {
                    if i == changed {
                        format!("{v}{BREAK}")
                    } else {
                        (*v).into()
                    }
                })
                .collect();
            let form: Vec<(&str, &str)> = form
                .iter()
                .zip(&values)
                .map(|((k, _), v)| (*k, v.as_str()))
                .collect();
            lab.post_form(path, &form).await;
            check(&format!("{path} {}", form[changed].0));
        }
    }

    // what a browser sends: addresses, and the name and password at sign-in
    let broken: String = form_urlencoded::byte_serialize(BREAK.as_bytes()).collect();
    let good = AuthParams::new(&client, "DEVICE1", &Pkce::new()).url();
    let mut browser = lab.browser();
    let (path, query) = good.split_once('?').unwrap();
    let fields: Vec<&str> = query.split('&').collect();
    for changed in 0..fields.len() {
        let query: Vec<String> = fields
            .iter()
            .enumerate()
            .map(|(i, f)| {
                if i == changed {
                    format!("{f}{broken}")
                } else {
                    (*f).into()
                }
            })
            .collect();
        browser.get(&format!("{path}?{}", query.join("&"))).await;
        check(fields[changed]);
    }
    let escaped = broken.replace('+', "%20");
    for page in [
        format!("link?code={broken}"),
        format!("login?next={broken}"),
        format!("login?request={broken}"),
        format!("oidc/{escaped}/start"),
        format!("oidc/{escaped}/callback?state={broken}&error={broken}"),
        format!("account/session?device_id={broken}"),
    ] {
        browser.get(&page).await;
        check(&page);
    }
    browser
        .login("login", &format!("alice{BREAK}"), PASSWORD)
        .await;
    check("the name at sign-in");
    browser
        .login("login", "alice", &format!("{PASSWORD}{BREAK}"))
        .await;
    check("the password at sign-in");
}
