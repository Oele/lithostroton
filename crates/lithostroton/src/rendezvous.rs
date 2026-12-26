//! The rendezvous of sign-in with a QR code: a short-lived, unauthenticated place on the
//! homeserver where two devices swap messages to set up the secure channel of MSC4108.
//!
//! Two protocols are served:
//!
//! - MSC4388 (merged into the specification's proposals in November 2026): JSON, with
//!   `sequence_token` for compare-and-swap and transaction IDs for idempotent sends, at
//!   `/_matrix/client/v1/rendezvous` and its unstable form
//!   `/_matrix/client/unstable/io.element.msc4388/rendezvous`;
//! - the 2024 revision of MSC4108, which released matrix-rust-sdk versions still speak:
//!   `text/plain` bodies with `ETag`, `If-Match` and `If-None-Match`, created at
//!   `/_matrix/client/unstable/org.matrix.msc4108/rendezvous`, the session itself at
//!   `<issuer>/rendezvous/<id>`.
//!
//! Sessions live in memory, at most [`crate::RendezvousConfig::lifetime`], with payloads of
//! at most 4096 bytes, rate limits per address and a cap on how many exist at once.

// `Err` is the response to send, as axum handlers return it.
#![allow(clippy::result_large_err)]

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque},
    sync::Mutex,
    time::{Duration, SystemTime},
};

use axum::{
    Json,
    body::Bytes,
    extract::{Path, State},
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::{Value, json};

use crate::{
    config::RendezvousCreate,
    crypto,
    error::retry_after,
    host::HostError,
    http_util::{Peer, http_date, matrix_error},
    ratelimit::network_key,
    state::AppState,
};

/// The largest payload, in bytes (MSC4388, MSC4108).
pub(crate) const MAX_PAYLOAD: usize = 4096;
/// How many transaction IDs a session remembers; a normal exchange needs a handful.
const MAX_TXNS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Protocol {
    Msc4108,
    Msc4388,
}

/// Which path an MSC4388 request came in on: the error code for a concurrent write differs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Prefix {
    Stable,
    Unstable,
}

impl Prefix {
    fn concurrent_write(self) -> &'static str {
        match self {
            Prefix::Stable => "M_CONCURRENT_WRITE",
            Prefix::Unstable => "IO_ELEMENT_MSC4388_CONCURRENT_WRITE",
        }
    }
}

struct Session {
    protocol: Protocol,
    /// The network it was created from ([`network_key`]).
    network: String,
    data: Vec<u8>,
    /// The revision: the MSC4388 `sequence_token`.
    seq: u64,
    /// The MSC4108 `ETag` of the revision: unique to the session and the revision.
    etag: String,
    modified: SystemTime,
    expires: SystemTime,
    /// MSC4388: the `sequence_token` each successful send answered, by transaction ID.
    txns: HashMap<String, String>,
    txn_order: VecDeque<String>,
}

/// The rendezvous sessions of this process.
#[derive(Default)]
pub(crate) struct Sessions(Mutex<Places>);

impl Sessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, Places> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn prune(&self, now: SystemTime) {
        self.lock().prune(now);
    }
}

/// The sessions, and who has how many of them. Whoever keeps all places taken has this looked
/// at with every request, under the lock: nothing here but [`Places::prune`] goes over all
/// sessions.
#[derive(Default)]
struct Places {
    /// By ID, each with its number in `order`.
    sessions: HashMap<String, (u64, Session)>,
    /// The IDs in the order of creation, which is also that of expiry.
    order: BTreeMap<u64, String>,
    /// The numbers in `order` of each network's sessions.
    networks: HashMap<String, BTreeSet<u64>>,
    /// The networks by how many sessions they have.
    sizes: BTreeSet<(usize, String)>,
    created: u64,
}

impl Places {
    fn len(&self) -> usize {
        self.sessions.len()
    }

    fn get(&self, id: &str) -> Option<&Session> {
        self.sessions.get(id).map(|(_, s)| s)
    }

    fn get_mut(&mut self, id: &str) -> Option<&mut Session> {
        self.sessions.get_mut(id).map(|(_, s)| s)
    }

    /// Adds a session under an ID that is not in use.
    fn insert(&mut self, id: String, session: Session) {
        self.created += 1;
        let number = self.created;
        self.of_network(&session.network, |held| held.insert(number));
        self.order.insert(number, id.clone());
        self.sessions.insert(id, (number, session));
    }

    fn remove(&mut self, id: &str) {
        if let Some((number, session)) = self.sessions.remove(id) {
            self.order.remove(&number);
            self.of_network(&session.network, |held| held.remove(&number));
        }
    }

    /// Changes what a network has, and its place in `sizes` with it.
    fn of_network(&mut self, network: &str, change: impl FnOnce(&mut BTreeSet<u64>) -> bool) {
        let mut held = self.networks.remove(network).unwrap_or_default();
        self.sizes.remove(&(held.len(), network.to_owned()));
        change(&mut held);
        if !held.is_empty() {
            self.sizes.insert((held.len(), network.to_owned()));
            self.networks.insert(network.to_owned(), held);
        }
    }

    fn prune(&mut self, now: SystemTime) {
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, (_, s))| s.expires <= now)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            self.remove(&id);
        }
    }

    /// Makes room for a session from `network` when all places are taken: by the oldest, if it
    /// has expired. Otherwise the network with the most sessions gives up its newest, so that
    /// nobody can keep the others out by taking all places from a few networks. Whether there
    /// is room: not if no network has more than its share.
    fn make_room(&mut self, network: &str, now: SystemTime) -> bool {
        let oldest = self.order.values().next();
        let id = match oldest.filter(|id| self.get(id).is_some_and(|s| s.expires <= now)) {
            Some(id) => id,
            None => {
                let own = self.networks.get(network).map_or(0, BTreeSet::len);
                let Some(id) = self
                    .sizes
                    .last()
                    .filter(|(most, _)| *most > own + 1)
                    .and_then(|(_, network)| self.networks.get(network)?.last())
                    .and_then(|newest| self.order.get(newest))
                else {
                    return false;
                };
                id
            }
        }
        .clone();
        self.remove(&id);
        true
    }
}

fn new_etag() -> String {
    format!("\"{}\"", crypto::random_id())
}

/// Whether `s` follows the opaque identifier grammar: 1 to 255 of `[0-9A-Za-z-._~]`.
fn is_opaque_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 255
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

fn not_found() -> Response {
    matrix_error(
        StatusCode::NOT_FOUND,
        "M_NOT_FOUND",
        "No such rendezvous session, or it has expired.",
    )
}

fn unrecognized() -> Response {
    matrix_error(
        StatusCode::NOT_FOUND,
        "M_UNRECOGNIZED",
        "The rendezvous API is not enabled.",
    )
}

fn limited(wait: Duration) -> Response {
    let body = json!({
        "errcode": "M_LIMIT_EXCEEDED",
        "error": "Too many requests.",
        "retry_after_ms": wait.as_millis() as u64,
    });
    let mut resp = (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::RETRY_AFTER, retry_after(wait));
    resp
}

fn ms_left(expires: SystemTime, now: SystemTime) -> u64 {
    expires
        .duration_since(now)
        .unwrap_or(Duration::ZERO)
        .as_millis() as u64
}

/// Whether the request is a browser navigating to the URL (a link someone was sent): the
/// payload is not shown then (MSC4388 "Unsafe content").
fn is_navigation(headers: &HeaderMap) -> bool {
    let get = |name: &str| headers.get(name).map(|v| v.as_bytes().to_ascii_lowercase());
    get("sec-fetch-mode").as_deref() == Some(b"navigate")
        || matches!(
            get("sec-fetch-dest").as_deref(),
            Some(b"document" | b"iframe" | b"frame" | b"embed" | b"object")
        )
}

/// Checks the limits that every rendezvous request is held to. `Err` is the answer.
fn admit(state: &AppState, peer: &Peer) -> Result<(), Response> {
    if !state.config.rendezvous.enabled {
        return Err(unrecognized());
    }
    state.limits.rendezvous.check(&peer.0).map_err(limited)
}

/// Whether the requester may create a session, by the server's policy. A request with an
/// access token that does not work is answered 401, never taken as one without a token
/// (MSC4388 "Authentication").
async fn may_create(state: &AppState, headers: &HeaderMap) -> Result<bool, Response> {
    let token = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|t| !t.is_empty());
    let signed_in = match token {
        None => false,
        Some(token) => match state.host.authenticate(token).await {
            Ok(Some(_)) => true,
            Ok(None) | Err(HostError::Refused(_)) => {
                let body = json!({
                    "errcode": "M_UNKNOWN_TOKEN",
                    "error": "Unknown or expired access token.",
                    "soft_logout": false,
                });
                return Err((StatusCode::UNAUTHORIZED, Json(body)).into_response());
            }
            Err(HostError::Unsupported) => false,
            Err(e) => {
                tracing::error!(error = %e, "the homeserver failed to check an access token");
                return Err(matrix_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "M_UNKNOWN",
                    "Could not check the access token.",
                ));
            }
        },
    };
    Ok(match state.config.rendezvous.create {
        RendezvousCreate::Anyone => true,
        RendezvousCreate::SignedIn => signed_in,
    })
}

/// Creates a session with its first payload; `Err` is the answer.
fn create(
    state: &AppState,
    peer: &Peer,
    protocol: Protocol,
    data: Vec<u8>,
) -> Result<(String, SystemTime, SystemTime, String), Response> {
    let now = state.now();
    let expires = now + state.config.rendezvous.lifetime;
    let network = network_key(&peer.0);
    let mut sessions = state.rendezvous.lock();
    if sessions.len() >= state.config.rendezvous.max_sessions && !sessions.make_room(network, now) {
        tracing::warn!("rendezvous sessions at their cap");
        return Err(limited(Duration::from_secs(10)));
    }
    let id = crypto::random_id();
    let etag = new_etag();
    sessions.insert(
        id.clone(),
        Session {
            protocol,
            network: network.to_owned(),
            data,
            seq: 1,
            etag: etag.clone(),
            modified: now,
            expires,
            txns: HashMap::new(),
            txn_order: VecDeque::new(),
        },
    );
    Ok((id, now, expires, etag))
}

// ---- MSC4388 ----

/// `GET /_matrix/client/v1/rendezvous`: whether the requester may create a session.
pub(crate) async fn discover(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    match may_create(&state, &headers).await {
        Ok(ok) => Json(json!({ "create_available": ok })).into_response(),
        Err(r) => r,
    }
}

/// `POST /_matrix/client/v1/rendezvous`
pub(crate) async fn create_4388(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    if let Err(wait) = state.limits.rendezvous_create.check(&peer.0) {
        return limited(wait);
    }
    match may_create(&state, &headers).await {
        Ok(true) => {}
        Ok(false) => {
            return matrix_error(
                StatusCode::FORBIDDEN,
                "M_FORBIDDEN",
                "Sign in to create a rendezvous session on this server.",
            );
        }
        Err(r) => return r,
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return matrix_error(
            StatusCode::BAD_REQUEST,
            "M_NOT_JSON",
            "The body is not JSON.",
        );
    };
    let Some(data) = value.get("data").and_then(Value::as_str) else {
        return matrix_error(
            StatusCode::BAD_REQUEST,
            "M_BAD_JSON",
            "data must be a string.",
        );
    };
    if data.len() > MAX_PAYLOAD {
        return too_large();
    }
    match create(&state, &peer, Protocol::Msc4388, data.as_bytes().to_vec()) {
        Ok((id, now, expires, _)) => Json(json!({
            "id": id,
            "sequence_token": "1",
            "expires_in_ms": ms_left(expires, now),
        }))
        .into_response(),
        Err(r) => r,
    }
}

fn too_large() -> Response {
    matrix_error(
        StatusCode::PAYLOAD_TOO_LARGE,
        "M_TOO_LARGE",
        "The payload is larger than 4096 bytes.",
    )
}

/// `PUT /_matrix/client/v1/rendezvous/{id}/{txnId}`
pub(crate) async fn send_4388(
    state: AppState,
    prefix: Prefix,
    peer: Peer,
    id: String,
    txn: String,
    body: Bytes,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    let now = state.now();
    let mut sessions = state.rendezvous.lock();
    let Some(session) = sessions
        .get_mut(&id)
        .filter(|s| s.protocol == Protocol::Msc4388 && s.expires > now)
    else {
        return not_found();
    };
    // a retry of a send that succeeded gets the same answer, before anything is checked
    if let Some(seq) = session.txns.get(&txn) {
        return Json(json!({ "sequence_token": seq })).into_response();
    }
    if !is_opaque_id(&txn) {
        return matrix_error(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "The transaction ID is not an opaque identifier.",
        );
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return matrix_error(
            StatusCode::BAD_REQUEST,
            "M_NOT_JSON",
            "The body is not JSON.",
        );
    };
    let (Some(seq), Some(data)) = (
        value.get("sequence_token").and_then(Value::as_str),
        value.get("data").and_then(Value::as_str),
    ) else {
        return matrix_error(
            StatusCode::BAD_REQUEST,
            "M_BAD_JSON",
            "sequence_token and data must be strings.",
        );
    };
    if seq != session.seq.to_string() {
        return matrix_error(
            StatusCode::CONFLICT,
            prefix.concurrent_write(),
            "The payload has changed since that sequence token.",
        );
    }
    if data.len() > MAX_PAYLOAD {
        return too_large();
    }
    session.seq += 1;
    session.data = data.as_bytes().to_vec();
    session.etag = new_etag();
    session.modified = now;
    let token = session.seq.to_string();
    if session.txn_order.len() >= MAX_TXNS
        && let Some(oldest) = session.txn_order.pop_front()
    {
        session.txns.remove(&oldest);
    }
    session.txns.insert(txn.clone(), token.clone());
    session.txn_order.push_back(txn);
    Json(json!({ "sequence_token": token })).into_response()
}

/// `GET /_matrix/client/v1/rendezvous/{id}`
pub(crate) async fn receive_4388(
    state: AppState,
    peer: Peer,
    headers: HeaderMap,
    id: String,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    if is_navigation(&headers) {
        return matrix_error(
            StatusCode::FORBIDDEN,
            "M_FORBIDDEN",
            "A rendezvous session is not a page.",
        );
    }
    let now = state.now();
    let sessions = state.rendezvous.lock();
    match sessions
        .get(&id)
        .filter(|s| s.protocol == Protocol::Msc4388 && s.expires > now)
    {
        Some(s) => Json(json!({
            "data": String::from_utf8_lossy(&s.data),
            "sequence_token": s.seq.to_string(),
            "expires_in_ms": ms_left(s.expires, now),
        }))
        .into_response(),
        None => not_found(),
    }
}

/// `DELETE /_matrix/client/v1/rendezvous/{id}`
pub(crate) async fn cancel_4388(state: AppState, peer: Peer, id: String) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    let now = state.now();
    let mut sessions = state.rendezvous.lock();
    match sessions.get(&id) {
        Some(s) if s.protocol == Protocol::Msc4388 && s.expires > now => {
            sessions.remove(&id);
            Json(json!({})).into_response()
        }
        _ => not_found(),
    }
}

// ---- MSC4108, 2024 revision ----

/// The headers every MSC4108 response of a session carries.
fn common_headers(h: &mut HeaderMap, etag: &str, expires: SystemTime, modified: SystemTime) {
    let set = |h: &mut HeaderMap, name: header::HeaderName, v: &str| {
        if let Ok(v) = HeaderValue::from_str(v) {
            h.insert(name, v);
        }
    };
    set(h, header::ETAG, etag);
    set(h, header::EXPIRES, &http_date(expires));
    set(h, header::LAST_MODIFIED, &http_date(modified));
    // no-transform: proxies that follow RFC 9111 leave the payload and its tag alone
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-transform"),
    );
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("ETag"),
    );
}

/// An MSC4108 error: a new error code goes in `org.matrix.msc4108.errcode`, under
/// `M_UNKNOWN`.
fn error_4108(status: StatusCode, errcode: &str, error: &str) -> Response {
    let body = if errcode == "M_CONCURRENT_WRITE" {
        json!({ "errcode": "M_UNKNOWN", "org.matrix.msc4108.errcode": errcode, "error": error })
    } else {
        json!({ "errcode": errcode, "error": error })
    };
    let mut resp = (status, Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// The payload of an MSC4108 request: a `text/plain` body of at most 4096 bytes.
fn text_body(headers: &HeaderMap, body: &[u8]) -> Result<Vec<u8>, Response> {
    let Some(ct) = headers.get(header::CONTENT_TYPE) else {
        return Err(error_4108(
            StatusCode::BAD_REQUEST,
            "M_MISSING_PARAM",
            "Content-Type is required.",
        ));
    };
    let media = ct
        .to_str()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if !media.eq_ignore_ascii_case("text/plain") {
        return Err(error_4108(
            StatusCode::BAD_REQUEST,
            "M_INVALID_PARAM",
            "Content-Type must be text/plain.",
        ));
    }
    if body.len() > MAX_PAYLOAD {
        return Err(error_4108(
            StatusCode::PAYLOAD_TOO_LARGE,
            "M_TOO_LARGE",
            "The payload is larger than 4096 bytes.",
        ));
    }
    Ok(body.to_vec())
}

/// `POST /_matrix/client/unstable/org.matrix.msc4108/rendezvous`
pub(crate) async fn create_4108(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    if let Err(wait) = state.limits.rendezvous_create.check(&peer.0) {
        return limited(wait);
    }
    match may_create(&state, &headers).await {
        Ok(true) => {}
        Ok(false) => {
            return error_4108(
                StatusCode::FORBIDDEN,
                "M_FORBIDDEN",
                "Sign in to create a rendezvous session on this server.",
            );
        }
        Err(r) => return r,
    }
    let data = match text_body(&headers, &body) {
        Ok(d) => d,
        Err(r) => return r,
    };
    match create(&state, &peer, Protocol::Msc4108, data) {
        Ok((id, now, expires, etag)) => {
            let url = state.url(&format!("rendezvous/{id}"));
            let mut resp = (StatusCode::CREATED, Json(json!({ "url": url }))).into_response();
            common_headers(resp.headers_mut(), &etag, expires, now);
            resp
        }
        Err(r) => r,
    }
}

/// An `ETag` as sent back in `If-Match` or `If-None-Match`: a single one, strong or weak.
///
/// RFC 9110 has `If-Match` compare strongly, so a weak tag would never match. But a proxy
/// that compresses the `text/plain` payload marks our tag weak (nginx's gzip does, whatever
/// `Cache-Control: no-transform` says), and clients send back the tag they got. Each version of
/// a payload has its own random tag, and the payload under a tag never changes, so the weak
/// form names the same version and compare-and-swap holds: `W/"x"` matches `"x"`.
fn etag_matches(sent: &HeaderValue, current: &str) -> Option<bool> {
    let s = sent.to_str().ok()?.trim();
    let s = s.strip_prefix("W/").unwrap_or(s);
    if s.contains(',') || s == "*" {
        return None;
    }
    let bare = |e: &str| e.trim_matches('"').to_owned();
    Some(crypto::ct_eq(bare(s).as_bytes(), bare(current).as_bytes()))
}

/// `GET <issuer>/rendezvous/{id}`
pub(crate) async fn receive_4108(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    if is_navigation(&headers) {
        return error_4108(
            StatusCode::FORBIDDEN,
            "M_FORBIDDEN",
            "A rendezvous session is not a page.",
        );
    }
    let now = state.now();
    let sessions = state.rendezvous.lock();
    let Some(s) = sessions
        .get(&id)
        .filter(|s| s.protocol == Protocol::Msc4108 && s.expires > now)
    else {
        return error_4108(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "No such rendezvous session.",
        );
    };
    let unchanged = headers
        .get(header::IF_NONE_MATCH)
        .and_then(|v| etag_matches(v, &s.etag))
        .unwrap_or(false);
    let mut resp = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut r = (StatusCode::OK, s.data.clone()).into_response();
        r.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        r
    };
    common_headers(resp.headers_mut(), &s.etag, s.expires, s.modified);
    resp
}

/// `PUT <issuer>/rendezvous/{id}`
pub(crate) async fn send_4108(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    let Some(if_match) = headers.get(header::IF_MATCH).cloned() else {
        return error_4108(
            StatusCode::BAD_REQUEST,
            "M_MISSING_PARAM",
            "If-Match is required.",
        );
    };
    let data = match text_body(&headers, &body) {
        Ok(d) => d,
        Err(r) => return r,
    };
    let now = state.now();
    let mut sessions = state.rendezvous.lock();
    let Some(s) = sessions
        .get_mut(&id)
        .filter(|s| s.protocol == Protocol::Msc4108 && s.expires > now)
    else {
        return error_4108(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "No such rendezvous session.",
        );
    };
    match etag_matches(&if_match, &s.etag) {
        None => {
            return error_4108(
                StatusCode::BAD_REQUEST,
                "M_INVALID_PARAM",
                "If-Match must be one ETag.",
            );
        }
        Some(false) => {
            let mut resp = error_4108(
                StatusCode::PRECONDITION_FAILED,
                "M_CONCURRENT_WRITE",
                "The payload has changed since that ETag.",
            );
            common_headers(resp.headers_mut(), &s.etag, s.expires, s.modified);
            return resp;
        }
        Some(true) => {}
    }
    s.data = data;
    s.seq += 1;
    s.etag = new_etag();
    s.modified = now;
    let mut resp = StatusCode::ACCEPTED.into_response();
    common_headers(resp.headers_mut(), &s.etag, s.expires, s.modified);
    resp
}

/// `DELETE <issuer>/rendezvous/{id}`
pub(crate) async fn cancel_4108(
    State(state): State<AppState>,
    peer: Peer,
    Path(id): Path<String>,
) -> Response {
    if let Err(r) = admit(&state, &peer) {
        return r;
    }
    let now = state.now();
    let mut sessions = state.rendezvous.lock();
    match sessions.get(&id) {
        Some(s) if s.protocol == Protocol::Msc4108 && s.expires > now => {
            sessions.remove(&id);
            StatusCode::NO_CONTENT.into_response()
        }
        _ => error_4108(
            StatusCode::NOT_FOUND,
            "M_NOT_FOUND",
            "No such rendezvous session.",
        ),
    }
}

/// CORS of the MSC4108 session URL: any origin, and the headers its protocol needs.
pub(crate) async fn cors_4108(
    State(state): State<AppState>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let preflight = req.method() == http::Method::OPTIONS;
    let mut resp = if preflight {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    if state.config.cors {
        let h = resp.headers_mut();
        h.insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            HeaderValue::from_static("*"),
        );
        h.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("ETag"),
        );
        if preflight {
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, PUT, DELETE"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Content-Type, If-Match, If-None-Match"),
            );
            h.insert(
                header::ACCESS_CONTROL_MAX_AGE,
                HeaderValue::from_static("86400"),
            );
        }
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What [`Places`] keeps beside the sessions says the same as the sessions do, whatever
    /// comes and goes.
    #[test]
    fn places_add_up() {
        const MOST: usize = 40;
        let start = SystemTime::UNIX_EPOCH;
        let mut places = Places::default();
        // a fixed sequence that looks random (a linear congruential generator)
        let mut seed: u64 = 1;
        let mut random = |below: u64| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) % below
        };
        let (mut refused, mut gave_way) = (0, 0);
        for step in 0..5000_u64 {
            let now = start + Duration::from_secs(step);
            match random(10) {
                0 => {
                    let some = places.order.values().nth(random(MOST as u64) as usize);
                    if let Some(id) = some.cloned() {
                        places.remove(&id);
                        assert!(places.get(&id).is_none());
                    }
                }
                1 if step % 7 == 0 => {
                    places.prune(now);
                    assert!(places.sessions.values().all(|(_, s)| s.expires > now));
                }
                _ => {
                    // the first networks ask far more often than the last
                    let network = format!("net{}", random(12) * random(12) / 12);
                    let mut held: HashMap<&str, usize> = HashMap::new();
                    for (_, s) in places.sessions.values() {
                        *held.entry(&s.network).or_default() += 1;
                    }
                    let own = held.get(network.as_str()).copied().unwrap_or(0);
                    let most = held.values().copied().max().unwrap_or(0);
                    let full = places.len() >= MOST;
                    let expired = places.sessions.values().any(|(_, s)| s.expires <= now);
                    let room = !full || places.make_room(&network, now);
                    assert_eq!(room, !full || expired || most > own + 1);
                    if !room {
                        refused += 1;
                        continue;
                    }
                    gave_way += usize::from(full && !expired);
                    let session = Session {
                        protocol: Protocol::Msc4388,
                        network,
                        data: Vec::new(),
                        seq: 1,
                        etag: String::new(),
                        modified: now,
                        expires: now + Duration::from_secs(300),
                        txns: HashMap::new(),
                        txn_order: VecDeque::new(),
                    };
                    places.insert(step.to_string(), session);
                }
            }
            assert!(places.len() <= MOST);
            assert_eq!(places.order.len(), places.len());
            let mut networks: HashMap<String, BTreeSet<u64>> = HashMap::new();
            for (id, (number, s)) in &places.sessions {
                assert_eq!(places.order.get(number), Some(id));
                networks
                    .entry(s.network.clone())
                    .or_default()
                    .insert(*number);
            }
            assert_eq!(places.networks, networks);
            let sizes = networks.into_iter().map(|(n, held)| (held.len(), n));
            assert_eq!(places.sizes, sizes.collect());
        }
        assert!(refused > 0 && gave_way > 0, "{refused} {gave_way}");
    }

    #[test]
    fn opaque_ids() {
        assert!(is_opaque_id("mLDVAsAqLnzUonKnmnzUyC7B"));
        assert!(is_opaque_id("a.b-c_d~e"));
        assert!(!is_opaque_id(""));
        assert!(!is_opaque_id("a/b"));
        assert!(!is_opaque_id(&"a".repeat(256)));
    }

    #[test]
    fn etags() {
        let cur = "\"abc\"";
        assert_eq!(
            etag_matches(&HeaderValue::from_static("\"abc\""), cur),
            Some(true)
        );
        assert_eq!(
            etag_matches(&HeaderValue::from_static("abc"), cur),
            Some(true)
        );
        assert_eq!(
            etag_matches(&HeaderValue::from_static("\"abd\""), cur),
            Some(false)
        );
        // as a compressing proxy marks it
        assert_eq!(
            etag_matches(&HeaderValue::from_static("W/\"abc\""), cur),
            Some(true)
        );
        assert_eq!(
            etag_matches(&HeaderValue::from_static("W/\"abd\""), cur),
            Some(false)
        );
        assert_eq!(etag_matches(&HeaderValue::from_static("*"), cur), None);
        assert_eq!(
            etag_matches(&HeaderValue::from_static("\"a\", \"b\""), cur),
            None
        );
    }

    #[test]
    fn navigations() {
        let mut h = HeaderMap::new();
        assert!(!is_navigation(&h));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h.insert("sec-fetch-dest", HeaderValue::from_static("empty"));
        assert!(!is_navigation(&h));
        h.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        assert!(is_navigation(&h));
    }
}
