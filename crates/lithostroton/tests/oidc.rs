//! An operator-configured OpenID Provider and a browser complete the real authorization
//! code, PKCE, signed ID-token, account linking and subsequent login flows on loopback.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    response::Redirect,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use common::*;
use http::StatusCode;
use lithostroton::OidcProvider;
use openidconnect::{
    JsonWebKeyId, PrivateSigningKey,
    core::{CoreIdToken, CoreIdTokenClaims, CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey},
};
use rsa::{
    RsaPrivateKey,
    pkcs1::{EncodeRsaPrivateKey, LineEnding},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::net::TcpListener;
use url::Url;

const CLIENT: &str = "lab-client";
const LOCAL: &str = "http://localhost:39400/_lithostroton/";
const START: &str = "oidc/lab/start";

struct Provider {
    issuer: String,
    key: CoreRsaPrivateSigningKey,
    codes: Mutex<HashMap<String, HashMap<String, String>>>,
}

async fn discovery(State(p): State<Arc<Provider>>) -> Json<Value> {
    Json(json!({
        "issuer": p.issuer, "authorization_endpoint": format!("{}/authorize", p.issuer),
        "token_endpoint": format!("{}/token", p.issuer), "jwks_uri": format!("{}/keys", p.issuer),
        "response_types_supported": ["code"], "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"]
    }))
}

async fn keys(State(p): State<Arc<Provider>>) -> Json<Value> {
    Json(json!({"keys": [p.key.as_verification_key()]}))
}

async fn authorize(
    State(p): State<Arc<Provider>>,
    Query(q): Query<HashMap<String, String>>,
) -> Redirect {
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], format!("{LOCAL}oidc/lab/callback"));
    let code = q["state"].clone();
    let mut redirect = Url::parse(&q["redirect_uri"]).unwrap();
    redirect
        .query_pairs_mut()
        .append_pair("state", &q["state"])
        .append_pair("code", &code);
    p.codes.lock().unwrap().insert(code, q);
    Redirect::to(redirect.as_str())
}

async fn token(
    State(p): State<Arc<Provider>>,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    let grant = p
        .codes
        .lock()
        .unwrap()
        .remove(&form["code"])
        .expect("one-use authorization code");
    assert_eq!(form["client_id"], CLIENT);
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["redirect_uri"], grant["redirect_uri"]);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(Sha256::digest(form["code_verifier"].as_bytes())),
        grant["code_challenge"]
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims: CoreIdTokenClaims = serde_json::from_value(json!({
        "iss": p.issuer, "sub": "persistent-subject", "aud": [CLIENT], "iat": now,
        "auth_time": now, "exp": now + 300, "nonce": grant["nonce"],
        "preferred_username": "alice", "email": "alice@example.org", "email_verified": true
    }))
    .unwrap();
    let signed = CoreIdToken::new(
        claims,
        &p.key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        None,
        None,
    )
    .unwrap();
    Json(
        json!({"access_token":"lab-provider-access", "token_type":"Bearer", "id_token":signed.to_string()}),
    )
}

async fn provider() -> (String, tokio::task::JoinHandle<()>) {
    let mut listener = None;
    for port in 39470..=39499 {
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(bound) => {
                listener = Some(bound);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(e) => panic!("could not bind OIDC test listener: {e}"),
        }
    }
    let listener = listener.expect("a free lab port");
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let key = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
        .unwrap()
        .to_pkcs1_pem(LineEnding::LF)
        .unwrap();
    let state = Arc::new(Provider {
        issuer: issuer.clone(),
        key: CoreRsaPrivateSigningKey::from_pem(&key, Some(JsonWebKeyId::new("lab-key".into())))
            .unwrap(),
        codes: Mutex::default(),
    });
    let service = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/keys", get(keys))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(state);
    (
        issuer,
        tokio::spawn(async move { axum::serve(listener, service).await.unwrap() }),
    )
}

async fn begin(browser: &mut Browser<'_>, page_path: &str, action: &str) -> String {
    let page = browser.get(page_path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let form = page
        .body
        .split(&format!("action=\"{PREFIX}/{START}\""))
        .nth(1)
        .expect("provider form");
    let csrf = hidden_in(form, "csrf").unwrap();
    let next = hidden_in(form, "next").unwrap();
    let r = browser
        .post(
            START,
            &[
                ("csrf", &csrf),
                ("action", action),
                ("current", PASSWORD),
                ("next", &next),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let reply = client.get(r.location()).send().await.unwrap();
    let callback = Url::parse(reply.headers()["location"].to_str().unwrap()).unwrap();
    format!("{}?{}", callback.path(), callback.query().unwrap())
}

#[tokio::test]
async fn external_identity_must_be_linked_before_it_signs_in() {
    let (issuer, server) = provider().await;
    let lab = Lab::with(|c| {
        c.issuer = LOCAL.parse().unwrap();
        c.oidc_providers
            .push(OidcProvider::new("lab", "Lab SSO", issuer, CLIENT, None));
    })
    .await;
    lab.host.enable_external_identities();
    let mut browser = lab.browser();
    let first = begin(&mut browser, "login", "login").await;
    let unlinked = browser.get(&first).await;
    assert_eq!(unlinked.status, StatusCode::FORBIDDEN, "{}", unlinked.body);
    assert_eq!(browser.get("account/").await.status, StatusCode::SEE_OTHER);

    let r = browser.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let callback = begin(&mut browser, "account/identities", "link").await;
    // A provider callback belongs to the browser that requested the link.
    let mut unrelated = lab.browser();
    assert!(unrelated.get(&callback).await.status.is_client_error());
    let linked = browser.get(&callback).await;
    assert!(
        linked.status.is_success() || linked.status.is_redirection(),
        "{}",
        linked.body
    );

    let mut other = lab.browser();
    let client = lab.register_web().await;
    let pkce = Pkce::new();
    let authorize = AuthParams::new(&client, "EXTERNAL", &pkce)
        .set("prompt", "login")
        .url();
    let login = other.get(&authorize).await.location();
    let callback = begin(&mut other, &login, "login").await;
    let r = other.get(&callback).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
    let consent = other.get(&r.location()).await;
    let allowed = other.answer_consent(&consent, "allow").await;
    let code = callback_params(&allowed.location())["code"].clone();
    let issued = exchange(&lab, &code, &client, WEB_REDIRECT, &pkce.verifier).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    let account = other.get("account/").await;
    assert!(account.body.contains(&lab.alice), "{}", account.body);
    assert!(other.get(&callback).await.status.is_client_error());
    let settings = browser.get("account/identities").await;
    let unlink = settings
        .body
        .split(&format!("action=\"{PREFIX}/account/identities\""))
        .nth(1)
        .unwrap();
    let csrf = hidden_in(unlink, "csrf").unwrap();
    let issuer = hidden_in(unlink, "issuer").unwrap();
    let subject = hidden_in(unlink, "subject").unwrap();
    let removed = browser
        .post(
            "account/identities",
            &[
                ("csrf", &csrf),
                ("action", "unlink"),
                ("issuer", &issuer),
                ("subject", &subject),
                ("current", PASSWORD),
            ],
        )
        .await;
    assert_eq!(removed.status, StatusCode::SEE_OTHER);
    let mut guest = lab.browser();
    let callback = begin(&mut guest, "login", "login").await;
    assert_eq!(guest.get(&callback).await.status, StatusCode::FORBIDDEN);
    server.abort();
}
