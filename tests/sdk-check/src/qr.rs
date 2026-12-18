//! Sign-in with a QR code between two matrix-sdk clients: an existing device, signed in with
//! the device code and holding the cross-signing keys, grants a sign-in to a new device. They
//! talk through Lithostroton's rendezvous; the new device signs in with Lithostroton's device
//! authorization grant, which the user allows in the existing device's browser; the existing
//! device then hands over its secrets, and sees the new device cross-signed by the account's
//! identity.
//!
//! It goes both ways round (the new device shows the code, then the existing one), over
//! MSC4388 and then over MSC4108. The SDK uses MSC4388 when the homeserver has it, so for the
//! MSC4108 run the homeserver as the clients see it answers the MSC4388 endpoints as one
//! without them, and the SDK falls back to MSC4108 as it would there. The lab does that
//! itself; in front of an external homeserver, a forwarder on 127.0.0.1 does it, and passes
//! everything else on unchanged.
//!
//! **Against a real homeserver this gives the account new cross-signing keys**: the existing
//! device bootstraps cross-signing. Hence only with `--qr`, and only for a throwaway account
//! that has no cross-signing keys yet: on an account that has them, it stops before uploading.

use std::{
    collections::{BTreeMap, HashMap},
    sync::atomic::{AtomicBool, Ordering},
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{Stream, StreamExt};
use lithostroton::testing::MemoryHost;
use matrix_sdk::{
    Client,
    authentication::oauth::{
        ClientRegistrationData,
        qrcode::{
            GeneratedQrProgress, GrantLoginProgress, LoginProgress, QrCodeData, QrCodeIntentData,
            QrCodeLoginSupport, QrProgress,
        },
        registration::OAuthGrantType,
    },
};
use serde_json::{Map, Value, json};
use tokio::task::JoinHandle;
use url::Url;

use crate::{
    Browser, http_client, sdk_client, sdk_device_code_login, sdk_registration, sdk_session,
    serve_local, session, unknown_token,
};

/// How long a sign-in may go without progress.
const STALL: Duration = Duration::from_secs(60);

/// Whether the homeserver, as the clients see it, serves MSC4388: the lab, or the forwarder in
/// front of an external homeserver. Off, its endpoints answer as on a homeserver without them.
static MSC4388_SERVED: AtomicBool = AtomicBool::new(true);

/// The ports the forwarder may take, the first free one.
const FORWARDER_PORTS: std::ops::RangeInclusive<u16> = 39480..=39489;

/// The QR check, against `homeserver`: the lab if `lab`, else a homeserver that the clients
/// reach through a forwarder.
pub async fn logins(homeserver: &str, user: &str, password: &str, lab: bool) -> Result<()> {
    let clients_homeserver = if lab {
        homeserver.to_owned()
    } else {
        let url = start_forwarder(homeserver).await?;
        println!(
            "    the QR check's clients reach the homeserver through {url}, which passes \
             everything on, and answers the MSC4388 endpoints with 404 M_UNRECOGNIZED \
             for the MSC4108 runs"
        );
        url
    };
    let mut browser = Browser::new()?;
    let existing = sdk_client(&clients_homeserver).await?;
    sdk_device_code_login(&existing, &mut browser, user, password).await?;
    let granted = grants(
        &existing,
        &clients_homeserver,
        homeserver,
        &mut browser,
        user,
        password,
    )
    .await;
    // the existing device signs out whatever came of it
    let logout = existing
        .oauth()
        .logout()
        .await
        .context("the existing device's logout");
    MSC4388_SERVED.store(true, Ordering::Relaxed);
    granted?;
    logout?;
    println!("ok  matrix-sdk: QR login: the existing device logged out");
    Ok(())
}

/// The existing device, signed in, takes cross-signing keys and grants the four sign-ins.
async fn grants(
    existing: &Client,
    clients_homeserver: &str,
    homeserver: &str,
    browser: &mut Browser,
    user: &str,
    password: &str,
) -> Result<()> {
    bootstrap_cross_signing(existing, homeserver).await?;
    println!(
        "    existing device {}, with new cross-signing keys",
        existing.device_id().context("no device ID")?
    );
    let support = existing.oauth().check_qr_grant_login_support().await?;
    ensure!(
        support == QrCodeLoginSupport::ScanAndGenerate,
        "the existing device may grant: {support:?}"
    );
    for msc4388 in [true, false] {
        MSC4388_SERVED.store(msc4388, Ordering::Relaxed);
        for new_shows in [true, false] {
            let new = sdk_client(clients_homeserver).await?;
            let support = new.oauth().check_qr_login_support().await?;
            ensure!(
                support == QrCodeLoginSupport::ScanAndGenerate,
                "the new device may sign in: {support:?}{}",
                if msc4388 {
                    " (may a device that is not signed in create an MSC4388 session?)"
                } else {
                    " (does /versions list org.matrix.msc4108 in its unstable_features?)"
                }
            );
            let shown_by = if new_shows { "new" } else { "existing" };
            let signed_in = async {
                let mut pair = Pair {
                    existing,
                    new: &new,
                    browser: &mut *browser,
                    user,
                    password,
                    msc4388,
                };
                let variant = if new_shows {
                    pair.code_on_new_device().await
                } else {
                    pair.code_on_existing_device().await
                }
                .with_context(|| format!("the code shown by the {shown_by} device"))?;
                ensure!(
                    cross_signing_complete(&new).await,
                    "the new device did not get the cross-signing keys"
                );
                cross_signed(existing, &new).await?;
                sdk_session(&new, homeserver).await?;
                anyhow::Ok(variant)
            }
            .await;
            let variant = match signed_in {
                Ok(variant) => variant,
                Err(e) => {
                    // a new device that got signed in does not stay
                    if new.session_meta().is_some() {
                        let _ = new.oauth().logout().await;
                    }
                    return Err(e);
                }
            };
            println!(
                "ok  matrix-sdk: QR login over {variant}, code on the {shown_by} device: \
                 rendezvous, device grant, secrets, cross-signed, whoami, refresh, logout"
            );
        }
    }
    Ok(())
}

/// Gives the account new cross-signing keys, unless it has some: replacing them takes the
/// user's approval (user-interactive auth), which is not for a check to give.
async fn bootstrap_cross_signing(existing: &Client, homeserver: &str) -> Result<()> {
    const HAS_KEYS: &str = "this account already has cross-signing keys; use a fresh throwaway \
                            account (the QR check gives the account new cross-signing keys)";
    ensure!(
        !has_cross_signing_keys(existing, homeserver)
            .await
            .context("looking up the account's cross-signing keys")?,
        HAS_KEYS
    );
    let encryption = existing.encryption();
    encryption.wait_for_e2ee_initialization_tasks().await;
    if let Err(e) = encryption.bootstrap_cross_signing(None).await {
        if let Some(uia) = e.as_uiaa_response() {
            let flows: Vec<String> = uia
                .flows
                .iter()
                .map(|f| {
                    let stages: Vec<&str> = f.stages.iter().map(|s| s.as_str()).collect();
                    stages.join(" + ")
                })
                .collect();
            bail!(
                "{HAS_KEYS}: the homeserver wants user-interactive auth for new cross-signing \
                 keys ({})",
                flows.join(", ")
            );
        }
        if e.as_client_api_error()
            .is_some_and(|api| api.status_code == StatusCode::FORBIDDEN)
        {
            return Err(e).context(format!(
                "{HAS_KEYS}: the homeserver refused new cross-signing keys"
            ));
        }
        return Err(e).context("bootstrapping cross-signing");
    }
    ensure!(
        cross_signing_complete(existing).await,
        "the existing device has no cross-signing keys"
    );
    Ok(())
}

/// Whether the homeserver has a master cross-signing key for the client's account. Asked
/// outside the SDK, which would take the answer for its own device list.
async fn has_cross_signing_keys(client: &Client, homeserver: &str) -> Result<bool> {
    let user_id = client.user_id().context("no user ID")?;
    let resp = http_client()?
        .post(format!("{homeserver}/_matrix/client/v3/keys/query"))
        .bearer_auth(client.access_token().context("no access token")?)
        .header("content-type", "application/json")
        .body(json!({ "device_keys": { user_id.as_str(): [] } }).to_string())
        .send()
        .await?;
    let status = resp.status();
    let body = resp.text().await?;
    ensure!(status.is_success(), "/keys/query: {status} {body}");
    let body: Value = serde_json::from_str(&body)?;
    Ok(body["master_keys"].get(user_id.as_str()).is_some())
}

/// Whether `existing`, asking the homeserver afresh, sees `new` cross-signed by the account's
/// identity (signed by its self-signing key, the identity being verified).
async fn cross_signed(existing: &Client, new: &Client) -> Result<()> {
    let user_id = new.user_id().context("no user ID")?;
    let device_id = new.device_id().context("no device ID")?;
    let encryption = existing.encryption();
    encryption
        .request_user_identity(user_id)
        .await
        .context("the existing device's key query")?;
    let device = encryption
        .get_device(user_id, device_id)
        .await?
        .with_context(|| format!("the existing device does not see device {device_id}"))?;
    ensure!(
        device.is_verified_with_cross_signing(),
        "the existing device does not see device {device_id} cross-signed by the account's \
         identity (signed by the self-signing key: {})",
        device.is_cross_signed_by_owner()
    );
    Ok(())
}

async fn cross_signing_complete(client: &Client) -> bool {
    let status = client.encryption().cross_signing_status().await;
    status.is_some_and(|s| s.is_complete())
}

/// The two devices of a sign-in, and the user with the existing device's browser.
struct Pair<'a> {
    existing: &'a Client,
    new: &'a Client,
    browser: &'a mut Browser,
    user: &'a str,
    password: &'a str,
    /// Whether the SDK should choose MSC4388 rather than MSC4108.
    msc4388: bool,
}

impl Pair<'_> {
    /// The new device shows the QR code and the existing device scans it. Returns the
    /// variant.
    async fn code_on_new_device(&mut self) -> Result<&'static str> {
        let registration = qr_registration()?;
        let login = self
            .new
            .oauth()
            .login_with_qr_code(Some(&registration))
            .generate();
        let mut login_progress = login.subscribe_to_progress();
        let login = Some(tokio::spawn(async move { Ok(login.await?) }));
        let mut grant = None;
        let driven = tokio::time::timeout(STALL, async {
            let qr = next(&mut login_progress, "the QR code", |p| match p {
                LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                    Some(qr)
                }
                _ => None,
            })
            .await?;
            let (qr, variant) = scan(&qr, self.msc4388)?;
            let scanned = self.existing.oauth().grant_login_with_qr_code().scan(&qr);
            let mut grant_progress = scanned.subscribe_to_progress();
            grant = Some(tokio::spawn(async move { Ok(scanned.await?) }));
            let check_code = next(&mut grant_progress, "the check code", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                    Some(check_code)
                }
                _ => None,
            })
            .await?;
            let prompt = next(&mut login_progress, "the check code prompt", |p| match p {
                LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(s)) => {
                    Some(s)
                }
                _ => None,
            })
            .await?;
            prompt.send(check_code).await?;
            self.consent(&mut grant_progress).await?;
            Ok(variant)
        })
        .await;
        outcome(
            driven,
            [("the new device", login), ("the existing device", grant)],
        )
        .await
    }

    /// The existing device shows the QR code and the new device scans it. Returns the
    /// variant.
    async fn code_on_existing_device(&mut self) -> Result<&'static str> {
        let generated = self.existing.oauth().grant_login_with_qr_code().generate();
        let mut grant_progress = generated.subscribe_to_progress();
        let grant = Some(tokio::spawn(async move { Ok(generated.await?) }));
        let mut login = None;
        let driven = tokio::time::timeout(STALL, async {
            let qr = next(&mut grant_progress, "the QR code", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                    Some(qr)
                }
                _ => None,
            })
            .await?;
            let (qr, variant) = scan(&qr, self.msc4388)?;
            let registration = qr_registration()?;
            let scanned = self
                .new
                .oauth()
                .login_with_qr_code(Some(&registration))
                .scan(&qr);
            let mut login_progress = scanned.subscribe_to_progress();
            login = Some(tokio::spawn(async move { Ok(scanned.await?) }));
            let check_code = next(&mut login_progress, "the check code", |p| match p {
                LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                    Some(check_code)
                }
                _ => None,
            })
            .await?;
            let prompt = next(&mut grant_progress, "the check code prompt", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                    s,
                )) => Some(s),
                _ => None,
            })
            .await?;
            prompt.send(check_code).await?;
            self.consent(&mut grant_progress).await?;
            Ok(variant)
        })
        .await;
        outcome(
            driven,
            [("the new device", login), ("the existing device", grant)],
        )
        .await
    }

    /// The user allows the new device at the verification URI, in the existing device's
    /// browser, which is signed in already, and tells the existing device to go on.
    async fn consent<Q>(
        &mut self,
        progress: &mut (impl Stream<Item = GrantLoginProgress<Q>> + Unpin),
    ) -> Result<()> {
        let (uri, go_on) = next(progress, "the verification URI", |p| match p {
            GrantLoginProgress::WaitingForAuth {
                verification_uri,
                continuation_sender,
            } => Some((verification_uri, continuation_sender)),
            _ => None,
        })
        .await?;
        self.browser
            .allow_device(&uri, self.user, self.password)
            .await?;
        go_on.confirm().await?;
        Ok(())
    }
}

fn qr_registration() -> Result<ClientRegistrationData> {
    sdk_registration(
        "lithostroton sdk qr check",
        vec![OAuthGrantType::DeviceCode],
    )
}

/// The QR code as the other device's camera reads it, through its encoding.
fn scan(qr: &QrCodeData, msc4388: bool) -> Result<(QrCodeData, &'static str)> {
    let read = QrCodeData::from_bytes(&qr.to_bytes())?;
    let chosen = matches!(read.intent_data(), QrCodeIntentData::Msc4388 { .. });
    ensure!(chosen == msc4388, "the SDK chose the other variant");
    Ok((read, if msc4388 { "MSC4388" } else { "MSC4108" }))
}

/// The next progress update that `pick` takes.
async fn next<P, T>(
    progress: &mut (impl Stream<Item = P> + Unpin),
    what: &str,
    pick: impl Fn(P) -> Option<T>,
) -> Result<T> {
    while let Some(p) = progress.next().await {
        if let Some(t) = pick(p) {
            return Ok(t);
        }
    }
    bail!("the progress ended before {what}")
}

/// What came of a sign-in: a device's own error first, as it says the most, then the driver's.
async fn outcome<T>(
    driven: Result<Result<T>, tokio::time::error::Elapsed>,
    devices: [(&'static str, Option<JoinHandle<Result<()>>>); 2],
) -> Result<T> {
    let driven = driven.unwrap_or_else(|_| Err(anyhow!("no progress for {STALL:?}")));
    for (who, task) in devices {
        let Some(mut task) = task else { continue };
        if driven.is_err() {
            // a device that is still waiting has nothing to say
            task.abort();
        }
        match tokio::time::timeout(STALL, &mut task).await {
            Ok(Ok(r)) => r.context(who)?,
            Ok(Err(e)) if e.is_cancelled() => {}
            Ok(Err(e)) => return Err(e).context(who),
            Err(_) => {
                task.abort();
                bail!("{who}: no progress for {STALL:?}");
            }
        }
    }
    driven
}

// ---- the forwarder, in front of an external homeserver ----

/// Starts a forwarder to `upstream` on 127.0.0.1, over https with the run's certificate. It
/// passes each request on and its answer back as they are, except that it answers the MSC4388
/// endpoints as a homeserver without them while MSC4388 is switched off. Returns its URL.
async fn start_forwarder(upstream: &str) -> Result<String> {
    let upstream: Url = upstream.parse().context("the homeserver URL")?;
    let http = http_client()?;
    let app = Router::new()
        .fallback(move |req: Request| forward(http.clone(), upstream.clone(), req))
        .layer(axum::middleware::from_fn(msc4388_switch));
    let mut taken = Vec::new();
    for port in FORWARDER_PORTS {
        match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(listener) => {
                serve_local(listener, app).await?;
                return Ok(format!("https://127.0.0.1:{port}"));
            }
            Err(e) => taken.push(format!("{port}: {e}")),
        }
    }
    bail!("no port for the forwarder: {}", taken.join("; "))
}

async fn forward(http: reqwest::Client, upstream: Url, req: Request) -> Response {
    match pass_on(&http, &upstream, req).await {
        Ok(resp) => resp,
        Err(e) => (
            StatusCode::BAD_GATEWAY,
            Json(json!({ "errcode": "M_UNKNOWN", "error": format!("forwarder: {e:#}") })),
        )
            .into_response(),
    }
}

/// Headers of one connection, not of the message: not passed on. The lengths and encodings
/// are the HTTP clients' and servers' own business on each side.
fn hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "host"
            | "connection"
            | "keep-alive"
            | "proxy-connection"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
            | "content-length"
            | "accept-encoding"
    )
}

async fn pass_on(http: &reqwest::Client, upstream: &Url, req: Request) -> Result<Response> {
    let (parts, body) = req.into_parts();
    let body = axum::body::to_bytes(body, 16 << 20).await?;
    let path = parts.uri.path_and_query().map_or("/", |p| p.as_str());
    let url = format!("{}{path}", upstream.as_str().trim_end_matches('/'));
    let mut headers = parts.headers;
    headers.retain(|name, _| !hop_by_hop(name.as_str()));
    let resp = http
        .request(parts.method, url)
        .headers(headers)
        .body(body)
        .send()
        .await?;
    let status = resp.status();
    let mut headers = resp.headers().clone();
    headers.retain(|name, _| !hop_by_hop(name.as_str()));
    let body = resp.bytes().await?;
    Ok((status, headers, body).into_response())
}

// ---- the lab ----

/// Answers the MSC4388 endpoints as a homeserver without them, while MSC4388 is switched off.
pub async fn msc4388_switch(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let msc4388 = path.starts_with("/_matrix/client/v1/rendezvous")
        || path.starts_with("/_matrix/client/unstable/io.element.msc4388/");
    if msc4388 && !MSC4388_SERVED.load(Ordering::Relaxed) {
        return unrecognized();
    }
    next.run(req).await
}

fn unrecognized() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "errcode": "M_UNRECOGNIZED", "error": "Unrecognized request" })),
    )
        .into_response()
}

/// What sign-in with a QR code needs of the homeserver besides Lithostroton: the devices,
/// which the existing device looks the new one up in, the end-to-end encryption keys, which
/// both devices upload and query, and the account data where the SDK looks for the secret
/// storage. The keys are kept, as a homeserver keeps them, so that the existing device can see
/// the new one cross-signed; there is no account data: the secrets go from device to device.
pub fn lab_routes(host: Arc<MemoryHost>) -> Router {
    let lab = Lab {
        host,
        keys: Arc::default(),
    };
    Router::new()
        .route("/_matrix/client/v3/devices/{device_id}", get(device))
        .route("/_matrix/client/v3/keys/upload", post(keys_upload))
        .route("/_matrix/client/v3/keys/query", post(keys_query))
        .route(
            "/_matrix/client/v3/keys/device_signing/upload",
            post(device_signing_upload),
        )
        .route(
            "/_matrix/client/v3/keys/signatures/upload",
            post(signatures_upload),
        )
        .route(
            "/_matrix/client/v3/user/{user_id}/account_data/{kind}",
            get(|| async { not_found("No such account data") }),
        )
        .with_state(lab)
}

#[derive(Clone)]
struct Lab {
    host: Arc<MemoryHost>,
    keys: Arc<Mutex<Keys>>,
}

/// The end-to-end encryption keys uploaded, by user ID.
#[derive(Default)]
struct Keys {
    /// The devices' keys, by device ID.
    devices: HashMap<String, BTreeMap<String, Value>>,
    /// The cross-signing keys, by usage: `master`, `self_signing`, `user_signing`.
    cross_signing: HashMap<String, BTreeMap<&'static str, Value>>,
}

impl Lab {
    fn keys(&self) -> std::sync::MutexGuard<'_, Keys> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The JSON body of a request, `{}` if it has none or is not JSON.
fn json_body(body: &Bytes) -> Value {
    serde_json::from_slice(body).unwrap_or_else(|_| json!({}))
}

/// Adds the signatures of `from` to `to`'s.
fn add_signatures(to: &mut Value, from: &Value) {
    let Some(from) = from.get("signatures").and_then(Value::as_object) else {
        return;
    };
    let Some(to) = to.as_object_mut() else {
        return;
    };
    let Some(signatures) = to
        .entry("signatures")
        .or_insert_with(|| json!({}))
        .as_object_mut()
    else {
        return;
    };
    for (signer, by_key) in from {
        let Some(by_key) = by_key.as_object() else {
            continue;
        };
        if let Some(mine) = signatures
            .entry(signer.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
        {
            mine.extend(by_key.clone());
        }
    }
}

async fn keys_upload(State(lab): State<Lab>, headers: HeaderMap, body: Bytes) -> Response {
    let Some((user_id, device_id)) = session(&lab.host, &headers) else {
        return unknown_token();
    };
    if let Some(uploaded) = json_body(&body).get("device_keys") {
        let mut keys = lab.keys();
        let devices = keys.devices.entry(user_id).or_default();
        let mut uploaded = uploaded.clone();
        if let Some(had) = devices.get(&device_id) {
            add_signatures(&mut uploaded, had);
        }
        devices.insert(device_id, uploaded);
    }
    Json(json!({ "one_time_key_counts": {} })).into_response()
}

async fn device_signing_upload(
    State(lab): State<Lab>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some((user_id, _)) = session(&lab.host, &headers) else {
        return unknown_token();
    };
    let body = json_body(&body);
    let mut keys = lab.keys();
    let mine = keys.cross_signing.entry(user_id).or_default();
    for (field, usage) in [
        ("master_key", "master"),
        ("self_signing_key", "self_signing"),
        ("user_signing_key", "user_signing"),
    ] {
        if let Some(key) = body.get(field) {
            mine.insert(usage, key.clone());
        }
    }
    Json(json!({})).into_response()
}

/// Signatures of devices, by device ID, and of cross-signing keys, by public key.
async fn signatures_upload(State(lab): State<Lab>, headers: HeaderMap, body: Bytes) -> Response {
    if session(&lab.host, &headers).is_none() {
        return unknown_token();
    }
    let body = json_body(&body);
    let mut keys = lab.keys();
    let mut failures = Map::new();
    for (user_id, signed) in body.as_object().into_iter().flatten() {
        for (key_id, object) in signed.as_object().into_iter().flatten() {
            let Keys {
                devices,
                cross_signing,
            } = &mut *keys;
            let key = match devices.get_mut(user_id).and_then(|d| d.get_mut(key_id)) {
                Some(device) => Some(device),
                None => cross_signing.get_mut(user_id).and_then(|c| {
                    c.values_mut().find(|k| {
                        k.get("keys")
                            .and_then(Value::as_object)
                            .is_some_and(|ks| ks.values().any(|v| v == key_id.as_str()))
                    })
                }),
            };
            match key {
                Some(key) => add_signatures(key, object),
                None => {
                    failures.entry(user_id.clone()).or_insert_with(|| json!({}))[key_id] =
                        json!({ "errcode": "M_NOT_FOUND", "error": "No such key" });
                }
            }
        }
    }
    Json(json!({ "failures": failures })).into_response()
}

/// The keys of the devices that are signed in, and the cross-signing keys; the user-signing
/// key only to its own user.
async fn keys_query(State(lab): State<Lab>, headers: HeaderMap, body: Bytes) -> Response {
    let Some((me, _)) = session(&lab.host, &headers) else {
        return unknown_token();
    };
    let body = json_body(&body);
    let keys = lab.keys();
    let mut answer = json!({
        "device_keys": {},
        "master_keys": {},
        "self_signing_keys": {},
        "user_signing_keys": {},
        "failures": {},
    });
    let wanted = body.get("device_keys").and_then(Value::as_object);
    for (user_id, asked) in wanted.into_iter().flatten() {
        let asked: Vec<&str> = asked
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        let signed_in = lab.host.device_ids(user_id);
        let devices: Map<String, Value> = keys
            .devices
            .get(user_id)
            .into_iter()
            .flatten()
            .filter(|(id, _)| signed_in.contains(id))
            .filter(|(id, _)| asked.is_empty() || asked.contains(&id.as_str()))
            .map(|(id, k)| (id.clone(), k.clone()))
            .collect();
        answer["device_keys"][user_id] = Value::Object(devices);
        for (usage, field) in [
            ("master", "master_keys"),
            ("self_signing", "self_signing_keys"),
            ("user_signing", "user_signing_keys"),
        ] {
            if usage == "user_signing" && *user_id != me {
                continue;
            }
            if let Some(key) = keys.cross_signing.get(user_id).and_then(|c| c.get(usage)) {
                answer[field][user_id] = key.clone();
            }
        }
    }
    Json(answer).into_response()
}

async fn device(
    State(lab): State<Lab>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Response {
    let Some((user_id, _)) = session(&lab.host, &headers) else {
        return unknown_token();
    };
    if lab.host.device_ids(&user_id).contains(&device_id) {
        Json(json!({ "device_id": device_id })).into_response()
    } else {
        not_found("No such device")
    }
}

fn not_found(error: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "errcode": "M_NOT_FOUND", "error": error })),
    )
        .into_response()
}
