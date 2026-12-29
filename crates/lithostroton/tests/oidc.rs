//! An operator-configured OpenID Provider and a browser complete the real authorization
//! code, PKCE, signed ID-token, account linking and subsequent login flows on loopback; a
//! provider that misbehaves, an attacker's browser and a careless user do not.
#![allow(clippy::unwrap_used, clippy::expect_used)]
mod common;

use axum::{
    Form, Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use common::*;
use http::{HeaderMap, StatusCode};
use lithostroton::{ExternalIdentities, Host, OidcProvider, VerifiedIdentity};
use openidconnect::{
    JsonWebKeyId, PrivateSigningKey,
    core::{
        CoreEdDsaPrivateSigningKey, CoreHmacKey, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKey,
        CoreJwsSigningAlgorithm, CoreRsaPrivateSigningKey,
    },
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
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering::SeqCst},
    },
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use url::Url;

const CLIENT: &str = "lab-client";
const SECRET: &str = "lab-client-secret";
const LOCAL: &str = "http://localhost:39400/_lithostroton/";
const START: &str = "oidc/lab/start";
const CALLBACK: &str = "/_lithostroton/oidc/lab/callback";
const SUBJECT: &str = "persistent-subject";
const FLOW_COOKIE: &str = "__Host-lithostroton-oidc";
const CSRF_COOKIE: &str = "__Secure-lithostroton-csrf";
const SESSION_COOKIE: &str = "__Secure-lithostroton-session";
const BOB_PASSWORD: &str = "bob's own long password";
const MIB: usize = 1024 * 1024;

/// A signing key of the provider.
enum Key {
    Rsa(CoreRsaPrivateSigningKey),
    Ed(CoreEdDsaPrivateSigningKey),
}

impl Key {
    fn rsa(kid: &str) -> Key {
        let pem = RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048)
            .unwrap()
            .to_pkcs1_pem(LineEnding::LF)
            .unwrap();
        Key::Rsa(
            CoreRsaPrivateSigningKey::from_pem(&pem, Some(JsonWebKeyId::new(kid.into()))).unwrap(),
        )
    }

    /// An Ed25519 key from a seed of 32 times `seed`: quick to make, for the lab only.
    fn ed(seed: u8, kid: &str) -> Key {
        // PKCS#8 for an Ed25519 private key, then the seed (RFC 8410 section 7)
        let mut der = vec![
            0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend([seed; 32]);
        let pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            STANDARD.encode(der)
        );
        Key::Ed(
            CoreEdDsaPrivateSigningKey::from_ed25519_pem(&pem, Some(JsonWebKeyId::new(kid.into())))
                .unwrap(),
        )
    }

    fn public(&self) -> CoreJsonWebKey {
        match self {
            Key::Rsa(k) => k.as_verification_key(),
            Key::Ed(k) => k.as_verification_key(),
        }
    }

    fn sign(&self, claims: CoreIdTokenClaims) -> String {
        match self {
            Key::Rsa(k) => CoreIdToken::new(
                claims,
                k,
                CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
                None,
                None,
            ),
            Key::Ed(k) => CoreIdToken::new(claims, k, CoreJwsSigningAlgorithm::EdDsa, None, None),
        }
        .unwrap()
        .to_string()
    }
}

/// What is wrong with the ID token the provider issues.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Defect {
    None,
    SignedByAnotherKey,
    AlgNone,
    Hs256,
    WrongIssuer,
    WrongAudience,
    Expired,
    WrongNonce,
    NoAuthTime,
}

/// What is wrong with the provider's discovery or keys.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Transport {
    Normal,
    /// Discovery answers with a redirect to the right document.
    RedirectedDiscovery,
    /// The keys are over 1 MiB, with a `Content-Length`.
    HugeKeys,
    /// The keys are over 1 MiB, chunked.
    HugeChunkedKeys,
    /// The keys are on plain http, at another host name.
    PlaintextKeys,
}

struct Provider {
    issuer: String,
    port: u16,
    /// A server that sends huge chunked keys.
    chunked_port: u16,
    secret: Option<&'static str>,
    /// (key ID, key): the first signs.
    keys: Mutex<Vec<(String, Key)>>,
    codes: Mutex<HashMap<String, HashMap<String, String>>>,
    /// The query of each authorization request.
    authorizations: Mutex<Vec<HashMap<String, String>>>,
    defect: Mutex<Defect>,
    transport: Mutex<Transport>,
    discoveries: AtomicUsize,
    key_fetches: AtomicUsize,
    /// Fetches of the document a redirected discovery points to.
    redirects_followed: AtomicUsize,
    /// The ID tokens issued.
    issued: Mutex<Vec<String>>,
}

impl Provider {
    fn defect(&self, defect: Defect) {
        *self.defect.lock().unwrap() = defect;
    }

    fn transport(&self, transport: Transport) {
        *self.transport.lock().unwrap() = transport;
    }

    fn last_authorization(&self) -> HashMap<String, String> {
        self.authorizations.lock().unwrap().last().unwrap().clone()
    }

    fn key_set(&self) -> Value {
        let keys: Vec<_> = self
            .keys
            .lock()
            .unwrap()
            .iter()
            .map(|(_, k)| k.public())
            .collect();
        json!({ "keys": keys })
    }

    fn huge_key_set(&self) -> Vec<u8> {
        let mut set = self.key_set();
        set["padding"] = json!("x".repeat(MIB));
        serde_json::to_vec(&set).unwrap()
    }
}

fn document(p: &Provider) -> Value {
    let jwks_uri = match *p.transport.lock().unwrap() {
        Transport::PlaintextKeys => format!("http://localhost:{}/keys", p.port),
        Transport::HugeChunkedKeys => format!("http://127.0.0.1:{}/keys", p.chunked_port),
        _ => format!("{}/keys", p.issuer),
    };
    json!({
        "issuer": p.issuer, "authorization_endpoint": format!("{}/authorize", p.issuer),
        "token_endpoint": format!("{}/token", p.issuer), "jwks_uri": jwks_uri,
        "response_types_supported": ["code"], "subject_types_supported": ["public"],
        // what the defects need: Lithostroton must refuse these itself
        "id_token_signing_alg_values_supported": ["RS256", "EdDSA", "HS256", "none"]
    })
}

async fn discovery(State(p): State<Arc<Provider>>) -> Response {
    p.discoveries.fetch_add(1, SeqCst);
    if *p.transport.lock().unwrap() == Transport::RedirectedDiscovery {
        return Redirect::temporary(&format!("{}/configuration", p.issuer)).into_response();
    }
    Json(document(&p)).into_response()
}

async fn redirected_discovery(State(p): State<Arc<Provider>>) -> Json<Value> {
    p.redirects_followed.fetch_add(1, SeqCst);
    Json(document(&p))
}

async fn keys(State(p): State<Arc<Provider>>) -> Response {
    p.key_fetches.fetch_add(1, SeqCst);
    if *p.transport.lock().unwrap() == Transport::HugeKeys {
        return (
            [(http::header::CONTENT_TYPE, "application/json")],
            p.huge_key_set(),
        )
            .into_response();
    }
    Json(p.key_set()).into_response()
}

async fn authorize(
    State(p): State<Arc<Provider>>,
    Query(q): Query<HashMap<String, String>>,
) -> Redirect {
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT);
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], format!("{LOCAL}oidc/lab/callback"));
    p.authorizations.lock().unwrap().push(q.clone());
    let code = format!("code-{}", q["state"]);
    let mut redirect = Url::parse(&q["redirect_uri"]).unwrap();
    redirect
        .query_pairs_mut()
        .append_pair("state", &q["state"])
        .append_pair("code", &code)
        .append_pair("iss", &p.issuer);
    p.codes.lock().unwrap().insert(code, q);
    Redirect::to(redirect.as_str())
}

/// An ID token with `alg` `none`, unsigned.
fn unsigned(claims: &CoreIdTokenClaims) -> String {
    format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
    )
}

async fn token(
    State(p): State<Arc<Provider>>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Json<Value> {
    let grant = p
        .codes
        .lock()
        .unwrap()
        .remove(&form["code"])
        .expect("one-use authorization code");
    match p.secret {
        Some(secret) => assert_eq!(
            headers["authorization"],
            format!("Basic {}", STANDARD.encode(format!("{CLIENT}:{secret}")))
        ),
        None => assert_eq!(form["client_id"], CLIENT),
    }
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
    let defect = *p.defect.lock().unwrap();
    let mut claims = json!({
        "iss": p.issuer, "sub": SUBJECT, "aud": [CLIENT], "iat": now,
        "auth_time": now, "exp": now + 300, "nonce": grant["nonce"],
        "preferred_username": "alice", "email": "alice@example.org", "email_verified": true
    });
    match defect {
        Defect::WrongIssuer => claims["iss"] = json!(format!("{}/another", p.issuer)),
        Defect::WrongAudience => claims["aud"] = json!(["another-client"]),
        Defect::Expired => {
            claims["iat"] = json!(now - 900);
            claims["auth_time"] = json!(now - 900);
            claims["exp"] = json!(now - 600);
        }
        Defect::WrongNonce => claims["nonce"] = json!("another nonce"),
        Defect::NoAuthTime => {
            claims.as_object_mut().unwrap().remove("auth_time");
        }
        _ => {}
    }
    let claims: CoreIdTokenClaims = serde_json::from_value(claims).unwrap();
    let id_token = match defect {
        // the provider's key ID, another key
        Defect::SignedByAnotherKey => Key::ed(99, &p.keys.lock().unwrap()[0].0).sign(claims),
        Defect::AlgNone => unsigned(&claims),
        Defect::Hs256 => CoreIdToken::new(
            claims,
            &CoreHmacKey::new(p.secret.unwrap_or(SECRET)),
            CoreJwsSigningAlgorithm::HmacSha256,
            None,
            None,
        )
        .unwrap()
        .to_string(),
        _ => p.keys.lock().unwrap()[0].1.sign(claims),
    };
    p.issued.lock().unwrap().push(id_token.clone());
    Json(json!({"access_token":"lab-provider-access", "token_type":"Bearer", "id_token": id_token}))
}

/// Serves huge keys, chunked, without a `Content-Length`, to each connection.
async fn serve_chunked(listener: TcpListener, p: Arc<Provider>) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let body = p.huge_key_set();
        tokio::spawn(async move {
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.ends_with(b"\r\n\r\n") {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => request.extend_from_slice(&buf[..n]),
                }
            }
            let mut response = b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                transfer-encoding: chunked\r\nconnection: close\r\n\r\n"
                .to_vec();
            for chunk in body.chunks(64 * 1024) {
                response.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                response.extend_from_slice(chunk);
                response.extend_from_slice(b"\r\n");
            }
            response.extend_from_slice(b"0\r\n\r\n");
            let _ = stream.write_all(&response).await;
        });
    }
}

/// A provider on loopback, with a client secret or for a public client.
async fn provider(secret: Option<&'static str>, key: Key) -> Arc<Provider> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let chunked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let p = Arc::new(Provider {
        issuer: format!("http://{addr}"),
        port: addr.port(),
        chunked_port: chunked.local_addr().unwrap().port(),
        secret,
        keys: Mutex::new(vec![("lab-key".into(), key)]),
        codes: Mutex::default(),
        authorizations: Mutex::default(),
        defect: Mutex::new(Defect::None),
        transport: Mutex::new(Transport::Normal),
        discoveries: AtomicUsize::new(0),
        key_fetches: AtomicUsize::new(0),
        redirects_followed: AtomicUsize::new(0),
        issued: Mutex::default(),
    });
    let service = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/configuration", get(redirected_discovery))
        .route("/keys", get(keys))
        .route("/authorize", get(authorize))
        .route("/token", post(token))
        .with_state(p.clone());
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });
    tokio::spawn(serve_chunked(chunked, p.clone()));
    p
}

/// Lithostroton with this provider, and external identities enabled.
async fn lab(p: &Provider) -> Lab {
    let issuer = p.issuer.clone();
    let secret = p.secret.map(str::to_owned);
    let lab = Lab::with(|c| {
        c.issuer = LOCAL.parse().unwrap();
        c.oidc_providers
            .push(OidcProvider::new("lab", "Lab SSO", issuer, CLIENT, secret));
    })
    .await;
    lab.host.enable_external_identities();
    lab
}

fn identity(p: &Provider, subject: &str) -> VerifiedIdentity {
    VerifiedIdentity {
        issuer: p.issuer.clone(),
        subject: subject.into(),
        preferred_username: None,
        name: None,
        verified_email: None,
    }
}

/// Links the provider's identity `subject` to `user_id`, as the host's provisioning can.
async fn link(lab: &Lab, p: &Provider, user_id: &str, subject: &str) {
    let user = lab.host.user(user_id).await.unwrap().unwrap();
    assert!(
        lab.host
            .link(user_id, &identity(p, subject), &user.credential_version)
            .await
            .unwrap()
    );
}

async fn owner(lab: &Lab, p: &Provider, subject: &str) -> Option<String> {
    lab.host
        .lookup(&p.issuer, subject)
        .await
        .unwrap()
        .map(|u| u.user_id)
}

/// Posts the provider's form on the page at `page_path`, as the browser does.
async fn start(browser: &mut Browser<'_>, page_path: &str, action: &str, password: &str) -> Resp {
    let page = browser.get(page_path).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let form = page
        .body
        .split(&format!("action=\"{PREFIX}/{START}\""))
        .nth(1)
        .expect("provider form");
    let csrf = hidden_in(form, "csrf").unwrap();
    let next = hidden_in(form, "next").unwrap();
    browser
        .post(
            START,
            &[
                ("csrf", &csrf),
                ("action", action),
                ("current", password),
                ("next", &next),
            ],
        )
        .await
}

/// Goes to the provider, which sends the browser back: the callback's path and query.
async fn upstream(location: &str) -> String {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let reply = client.get(location).send().await.unwrap();
    let callback = Url::parse(reply.headers()["location"].to_str().unwrap()).unwrap();
    format!("{}?{}", callback.path(), callback.query().unwrap())
}

/// Starts a sign-in (`login`) or link (`link`) and goes to the provider: the callback.
async fn begin(browser: &mut Browser<'_>, page_path: &str, action: &str) -> String {
    let r = start(browser, page_path, action, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    upstream(&r.location()).await
}

/// Whether the account page, loaded, shows a signed-in browser.
fn is_signed_in(page: &Resp) -> bool {
    page.status == StatusCode::OK
}

/// Posts the form that disconnects an identity on the identities page.
async fn unlink(
    browser: &mut Browser<'_>,
    csrf: &str,
    p: &Provider,
    subject: &str,
    password: &str,
) -> Resp {
    browser
        .post(
            "account/identities",
            &[
                ("csrf", csrf),
                ("action", "unlink"),
                ("issuer", &p.issuer),
                ("subject", subject),
                ("current", password),
            ],
        )
        .await
}

/// The page of a callback that is not completed: HTML that loads nothing and sends no
/// referrer, as its URL may hold a code, with a link back to where the flow started if that
/// is known (`back`).
fn assert_callback_page(r: &Resp, back: Option<&str>) {
    assert!(
        r.header("content-type")
            .is_some_and(|t| t.starts_with("text/html")),
        "{:?}",
        r.headers
    );
    assert!(r.body.contains("<title>Error: "), "{}", r.body);
    assert!(r.body.contains("role=\"alert\""), "{}", r.body);
    assert!(!r.body.contains("stylesheet"), "{}", r.body);
    assert!(
        r.body
            .contains("<meta name=\"referrer\" content=\"no-referrer\">"),
        "{}",
        r.body
    );
    assert_eq!(r.header("referrer-policy").as_deref(), Some("no-referrer"));
    match back {
        Some(href) => {
            assert!(href.starts_with(&format!("{PREFIX}/")), "{href}");
            assert!(
                r.body.contains(&format!("<a href=\"{href}\">")),
                "no link to {href} in {}",
                r.body
            );
        }
        None => assert!(!r.body.contains("<a "), "{}", r.body),
    }
}

async fn signs_in(lab: &Lab) -> StatusCode {
    let mut browser = lab.browser();
    let callback = begin(&mut browser, "login", "login").await;
    browser.get(&callback).await.status
}

#[tokio::test]
async fn external_identity_must_be_linked_before_it_signs_in() {
    let p = provider(None, Key::rsa("lab-key")).await;
    let lab = lab(&p).await;
    let mut browser = lab.browser();
    let first = begin(&mut browser, "login", "login").await;
    let unlinked = browser.get(&first).await;
    assert_eq!(unlinked.status, StatusCode::FORBIDDEN, "{}", unlinked.body);
    // back to the sign-in page the flow started from, to sign in with the password
    assert_callback_page(&unlinked, Some(&format!("{PREFIX}/login?next=account")));
    assert_eq!(browser.get("account/").await.status, StatusCode::SEE_OTHER);

    let r = browser.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let callback = begin(&mut browser, "account/identities", "link").await;
    // linking always has the provider authenticate the user again
    let asked = p.last_authorization();
    assert_eq!(asked["prompt"], "login");
    assert_eq!(asked["max_age"], "0");
    // A provider callback belongs to the browser that requested the link.
    let mut unrelated = lab.browser();
    assert!(unrelated.get(&callback).await.status.is_client_error());
    // ... even another tab of it without the flow's cookie
    let mut tab = lab.browser();
    tab.cookies = browser.cookies.clone();
    tab.cookies.remove(FLOW_COOKIE);
    let r = tab.get(&callback).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // no flow of this browser: there is no telling where it started
    assert_callback_page(&r, None);
    assert_eq!(owner(&lab, &p, SUBJECT).await, None);
    let linked = browser.get(&callback).await;
    assert_eq!(linked.status, StatusCode::SEE_OTHER, "{}", linked.body);
    assert_eq!(
        owner(&lab, &p, SUBJECT).await.as_deref(),
        Some(lab.alice.as_str())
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
}

/// Login CSRF by cookie tossing: a sibling subdomain can set the `__Secure-` CSRF cookie of a
/// victim's browser to the value of the attacker's, but not the `__Host-` flow cookie. The
/// attacker's callback URL then signs the victim in to nothing.
#[tokio::test]
async fn a_callback_needs_the_cookies_of_the_browser_that_started_it() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    let mut attacker = lab.browser();
    let started = start(&mut attacker, "login", "login", "").await;
    assert_eq!(started.status, StatusCode::SEE_OTHER, "{}", started.body);
    let set = started
        .headers
        .get_all(http::header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .find(|c| c.starts_with(&format!("{FLOW_COOKIE}=")))
        .expect("a flow cookie");
    for attribute in [
        "; Path=/;",
        "; Secure",
        "; HttpOnly",
        "; SameSite=Lax",
        "; Max-Age=600",
    ] {
        assert!(set.contains(attribute), "{set}");
    }
    assert!(!set.contains("Domain"), "{set}");
    let callback = upstream(&started.location()).await;
    let csrf = attacker.cookies[CSRF_COOKIE].clone();
    let flow = attacker.cookies[FLOW_COOKIE].clone();
    let another = URL_SAFE_NO_PAD.encode([7; 32]);
    for (case, cookies) in [
        (
            "the attacker's CSRF cookie only",
            vec![(CSRF_COOKIE, &csrf)],
        ),
        (
            "the attacker's CSRF cookie and another flow cookie",
            vec![(CSRF_COOKIE, &csrf), (FLOW_COOKIE, &another)],
        ),
        ("the flow cookie only", vec![(FLOW_COOKIE, &flow)]),
        (
            "the flow cookie and another CSRF cookie",
            vec![(CSRF_COOKIE, &another), (FLOW_COOKIE, &flow)],
        ),
    ] {
        let mut victim = lab.browser();
        victim.cookies = cookies
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.clone()))
            .collect();
        let r = victim.get(&callback).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{case}: {}", r.body);
        assert!(!victim.cookies.contains_key(SESSION_COOKIE), "{case}");
        assert!(!is_signed_in(&victim.get("account/").await), "{case}");
    }
    // the browser that started it completes it, once, and its flow cookie goes
    let r = attacker.get(&callback).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(!attacker.cookies.contains_key(FLOW_COOKIE));
    assert!(is_signed_in(&attacker.get("account/").await));
    attacker.cookies.insert(FLOW_COOKIE.into(), flow);
    assert_eq!(
        attacker.get(&callback).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn invalid_id_tokens_are_refused() {
    // a confidential client: the library would accept HS256 with its secret
    let p = provider(Some(SECRET), Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    for defect in [
        Defect::SignedByAnotherKey,
        Defect::AlgNone,
        Defect::Hs256,
        Defect::WrongIssuer,
        Defect::WrongAudience,
        Defect::Expired,
        Defect::WrongNonce,
    ] {
        p.defect(defect);
        let mut browser = lab.browser();
        let callback = begin(&mut browser, "login", "login").await;
        let r = browser.get(&callback).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{defect:?}: {}", r.body);
        assert!(!browser.cookies.contains_key(SESSION_COOKIE), "{defect:?}");
    }
    p.defect(Defect::None);
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_forced_login_needs_a_fresh_authentication_upstream() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    p.defect(Defect::NoAuthTime);
    // a plain sign-in neither asks for nor needs a new authentication
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
    let asked = p.last_authorization();
    assert!(!asked.contains_key("prompt") && !asked.contains_key("max_age"));

    let client = lab.register_web().await;
    let pkce = Pkce::new();
    let authorize = AuthParams::new(&client, "EXTERNAL", &pkce)
        .set("prompt", "login")
        .url();
    let mut browser = lab.browser();
    let login = browser.get(&authorize).await.location();
    let callback = begin(&mut browser, &login, "login").await;
    let asked = p.last_authorization();
    assert_eq!(asked["prompt"], "login");
    assert_eq!(asked["max_age"], "0");
    // without auth_time, the provider did not say it authenticated the user again
    let r = browser.get(&callback).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // back to the sign-in page of the same authorization request
    assert!(login.starts_with(&format!("{PREFIX}/login?next=authorize:")));
    assert_callback_page(&r, Some(&login));
    assert!(!browser.cookies.contains_key(SESSION_COOKIE));
    p.defect(Defect::None);
    let callback = begin(&mut browser, &login, "login").await;
    assert_eq!(browser.get(&callback).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn an_external_sign_in_answers_the_request_it_was_for() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    let client = lab.register_web().await;
    let mut browser = lab.browser();
    let request = AuthParams::new(&client, "EXTERNAL", &Pkce::new()).url();
    let login = browser.get(&request).await.location();
    let callback = begin(&mut browser, &login, "login").await;
    let consent = browser.get(&callback).await.location();
    let page = browser.get(&consent).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.location());
    let r = browser.answer_consent(&page, "allow").await;
    assert!(callback_params(&r.location()).contains_key("code"));
}

#[tokio::test]
async fn a_callback_with_an_error_or_another_issuer_is_refused() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    let mut browser = lab.browser();
    let parts = |callback: &str| {
        let params: HashMap<String, String> =
            form_urlencoded::parse(callback.split_once('?').unwrap().1.as_bytes())
                .into_owned()
                .collect();
        (params["state"].clone(), params["code"].clone())
    };

    let callback = begin(&mut browser, "login", "login").await;
    let flow = browser.cookies[FLOW_COOKIE].clone();
    let (state, _) = parts(&callback);
    let r = browser
        .get(&format!(
            "{CALLBACK}?{}",
            form(&[("state", &state), ("error", "access_denied")])
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_callback_page(&r, Some(&format!("{PREFIX}/login?next=account")));
    // the error ended the flow
    browser.cookies.insert(FLOW_COOKIE.into(), flow);
    let r = browser.get(&callback).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_callback_page(&r, None);

    let callback = begin(&mut browser, "login", "login").await;
    let flow = browser.cookies[FLOW_COOKIE].clone();
    let (state, code) = parts(&callback);
    let r = browser
        .get(&format!(
            "{CALLBACK}?{}",
            form(&[
                ("state", &state),
                ("code", &code),
                ("iss", "https://attacker.example")
            ])
        ))
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    browser.cookies.insert(FLOW_COOKIE.into(), flow);
    assert_eq!(browser.get(&callback).await.status, StatusCode::BAD_REQUEST);
    assert!(!is_signed_in(&browser.get("account/").await));

    // the provider's own issuer is fine
    let callback = begin(&mut browser, "login", "login").await;
    assert!(callback.contains("&iss="), "{callback}");
    assert_eq!(browser.get(&callback).await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn a_link_needs_the_password_and_a_csrf_token() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    let mut browser = lab.browser();
    let r = browser.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);

    let r = start(
        &mut browser,
        "account/identities",
        "link",
        "not the password",
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // the identities page again, the error tied to the password of the provider's form
    assert!(r.body.contains("<h1>External sign-in</h1>"), "{}", r.body);
    assert!(
        r.body.contains(
            "id=\"link-lab-current\" name=\"current\" autocomplete=\"current-password\" \
             required aria-describedby=\"error\" aria-invalid=\"true\" autofocus>"
        ),
        "{}",
        r.body
    );
    let page = browser.get("account/identities").await;
    let form = page
        .body
        .split(&format!("action=\"{PREFIX}/{START}\""))
        .nth(1)
        .unwrap();
    let next = hidden_in(form, "next").unwrap();
    let r = browser
        .post(
            START,
            &[("action", "link"), ("current", PASSWORD), ("next", &next)],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // the token of another form on the page (signing out) is not for linking
    let link_token = hidden_in(form, "csrf").unwrap();
    let other_token = page.hidden("csrf");
    assert_ne!(other_token, link_token);
    let r = browser
        .post(
            START,
            &[
                ("csrf", &other_token),
                ("action", "link"),
                ("current", PASSWORD),
                ("next", &next),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(!browser.cookies.contains_key(FLOW_COOKIE));
    assert_eq!(p.discoveries.load(SeqCst), 0);

    let r = start(&mut browser, "account/identities", "link", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

#[tokio::test]
async fn an_unlink_needs_the_password_and_removes_only_ones_own_link() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    let bob = lab.host.add_user("bob", BOB_PASSWORD);
    link(&lab, &p, &lab.alice, SUBJECT).await;
    link(&lab, &p, &bob, "bob-subject").await;
    let mut browser = lab.browser();
    let r = browser.login("login", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = browser.get("account/identities").await;
    let form = page
        .body
        .split(&format!("action=\"{PREFIX}/account/identities\""))
        .nth(1)
        .unwrap();
    let csrf = hidden_in(form, "csrf").unwrap();
    let r = unlink(&mut browser, &csrf, &p, SUBJECT, "not the password").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body.contains(
            "id=\"unlink-0-current\" name=\"current\" autocomplete=\"current-password\" \
             required aria-describedby=\"error\" aria-invalid=\"true\" autofocus>"
        ),
        "{}",
        r.body
    );
    assert_eq!(
        owner(&lab, &p, SUBJECT).await.as_deref(),
        Some(lab.alice.as_str())
    );
    let r = unlink(&mut browser, &csrf, &p, "bob-subject", PASSWORD).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // the same answer as for a link that is gone: nothing about bob's
    assert!(r.body.contains("could not be disconnected"), "{}", r.body);
    assert!(!r.body.contains("bob"), "{}", r.body);
    assert_eq!(
        owner(&lab, &p, "bob-subject").await.as_deref(),
        Some(bob.as_str())
    );
    let r = unlink(&mut browser, &csrf, &p, SUBJECT, PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(owner(&lab, &p, SUBJECT).await, None);
    assert_eq!(
        owner(&lab, &p, "bob-subject").await.as_deref(),
        Some(bob.as_str())
    );
}

#[tokio::test]
async fn a_link_fails_for_another_user_or_after_a_password_change() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    let bob = lab.host.add_user("bob", BOB_PASSWORD);

    // alice starts a link; bob signs in on that browser before it comes back
    let mut browser = lab.browser();
    browser.login("login", "alice", PASSWORD).await;
    let callback = begin(&mut browser, "account/identities", "link").await;
    browser.cookies.remove(SESSION_COOKIE);
    let r = browser.login("login", "bob", BOB_PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let r = browser.get(&callback).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    let identities = format!("{PREFIX}/account/identities");
    assert_callback_page(&r, Some(&identities));
    assert_eq!(owner(&lab, &p, SUBJECT).await, None);

    // alice's password changes while her link is at the provider
    let mut browser = lab.browser();
    browser.login("login", "alice", PASSWORD).await;
    let callback = begin(&mut browser, "account/identities", "link").await;
    lab.host
        .set_password(&lab.alice, "alice's new long password")
        .await
        .unwrap();
    let r = browser.get(&callback).await;
    assert!(r.status.is_client_error(), "{}: {}", r.status, r.body);
    assert_callback_page(&r, Some(&identities));
    assert_eq!(owner(&lab, &p, SUBJECT).await, None);
    assert!(lab.host.linked(&lab.alice).await.unwrap().is_empty());
    assert!(lab.host.linked(&bob).await.unwrap().is_empty());
}

#[tokio::test]
async fn the_provider_transport_follows_no_redirects_and_takes_no_huge_or_plaintext_answers() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    for transport in [
        Transport::RedirectedDiscovery,
        Transport::HugeKeys,
        Transport::HugeChunkedKeys,
        Transport::PlaintextKeys,
    ] {
        p.transport(transport);
        let mut browser = lab.browser();
        let r = start(&mut browser, "login", "login", "").await;
        assert_eq!(
            r.status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{transport:?}: {}",
            r.body
        );
        assert!(!browser.cookies.contains_key(FLOW_COOKIE), "{transport:?}");
    }
    assert_eq!(p.redirects_followed.load(SeqCst), 0);
    // the huge keys were fetched once, and the plaintext ones never
    assert_eq!(p.key_fetches.load(SeqCst), 1);
    p.transport(Transport::Normal);
    let mut browser = lab.browser();
    let r = start(&mut browser, "login", "login", "").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

#[tokio::test]
async fn discovery_and_keys_are_cached_and_keys_refetched_for_a_new_key() {
    let p = provider(None, Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
    assert_eq!(p.discoveries.load(SeqCst), 1);
    assert_eq!(p.key_fetches.load(SeqCst), 1);

    // the provider rotates its key: the keys were fetched less than a minute ago
    *p.keys.lock().unwrap() = vec![("rotated-key".into(), Key::ed(2, "rotated-key"))];
    assert_eq!(signs_in(&lab).await, StatusCode::BAD_REQUEST);
    assert_eq!(p.key_fetches.load(SeqCst), 1);
    lab.clock.advance(2 * MINUTE);
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
    assert_eq!(p.key_fetches.load(SeqCst), 2);
    assert_eq!(p.discoveries.load(SeqCst), 1);

    lab.clock.advance(10 * MINUTE);
    assert_eq!(signs_in(&lab).await, StatusCode::SEE_OTHER);
    assert_eq!(p.discoveries.load(SeqCst), 2);
    assert_eq!(p.key_fetches.load(SeqCst), 3);
}

thread_local! {
    static CAPTURED: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

/// The log of the threads that capture it. The fmt subscriber writes on the thread of the
/// event.
struct ThreadLog;

impl std::io::Write for ThreadLog {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        CAPTURED.with_borrow_mut(|log| {
            if let Some(log) = log {
                log.extend_from_slice(buf);
            }
        });
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Captures this thread's log. The subscriber is global: with one per thread, tracing can
/// keep a callsite disabled that another test's thread reached first.
fn capture_log() {
    static GLOBAL: std::sync::Once = std::sync::Once::new();
    GLOBAL.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| ThreadLog)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
    CAPTURED.set(Some(Vec::new()));
}

#[tokio::test]
async fn the_log_says_why_a_sign_in_failed_without_its_secrets() {
    // the test's runtime, its provider and Lithostroton all run on this thread
    capture_log();
    let p = provider(Some(SECRET), Key::ed(1, "lab-key")).await;
    let lab = lab(&p).await;
    link(&lab, &p, &lab.alice, SUBJECT).await;
    let mut secrets = vec![SECRET.to_owned(), "lab-provider-access".to_owned()];
    for defect in [Defect::WrongNonce, Defect::None] {
        p.defect(defect);
        let mut browser = lab.browser();
        let callback = begin(&mut browser, "login", "login").await;
        secrets.extend(browser.cookies.values().cloned());
        let asked = p.last_authorization();
        secrets.extend(["state", "nonce", "code_challenge"].map(|k| asked[k].clone()));
        browser.get(&callback).await;
        secrets.extend(browser.cookies.values().cloned());
        secrets.push(p.issued.lock().unwrap().last().unwrap().clone());
    }
    let log = String::from_utf8(CAPTURED.take().unwrap()).unwrap();
    assert!(log.contains("ID token rejected"), "{log}");
    assert!(log.contains("wrong nonce"), "{log}");
    assert!(log.contains("signed in with an external identity"), "{log}");
    for secret in secrets {
        assert!(!log.contains(&secret), "{secret} in {log}");
    }
}
