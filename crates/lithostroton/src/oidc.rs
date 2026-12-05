//! Sign in with an upstream OpenID Connect provider, or link its identity to a local
//! account after confirming that account's password. The homeserver owns the mapping.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    HostError, OidcProvider, User, VerifiedIdentity, account, crypto,
    form::Params,
    http_util::{CSRF_COOKIE, Csrf, Peer, SESSION_COOKIE, check_form, cookie, see_other},
    login::{AccountPage, Next, bad_form, is_ref, unavailable},
    pages::{self, esc, hidden},
    session,
    state::AppState,
};

/// Persistent, unique links from an upstream issuer and subject to an active Matrix
/// account. The host can pre-provision existing accounts. Mutable claims such as an email
/// address, preferred username, or display name must never identify the local account.
#[async_trait]
pub trait ExternalIdentities: Send + Sync {
    /// Resolve exactly this case-sensitive (issuer, subject) tuple for sign-in.
    async fn lookup(&self, issuer: &str, subject: &str) -> Result<Option<User>, HostError>;

    /// All linked (issuer, subject) pairs for this local user.
    async fn linked(&self, user_id: &str) -> Result<Vec<(String, String)>, HostError>;

    /// A non-secret revision of the account's credentials. Change it with the password
    /// and on deactivation. An inactive account returns None.
    async fn account_revision(&self, user_id: &str) -> Result<Option<String>, HostError>;

    /// Atomically check the active user's revision and link this verified identity.
    /// Return false on stale revision or if another local user already owns the tuple.
    async fn link(
        &self,
        user_id: &str,
        identity: &VerifiedIdentity,
        expected_revision: &str,
    ) -> Result<bool, HostError>;

    /// Atomically check the revision and remove only this user's exact link.
    async fn unlink(
        &self,
        user_id: &str,
        issuer: &str,
        subject: &str,
        expected_revision: &str,
    ) -> Result<bool, HostError>;
}

const KIND: &str = "upstream_oidc";
const MAX_TIME: Duration = Duration::from_secs(600);

#[derive(Serialize, Deserialize)]
enum Intent {
    Login {
        next: String,
    },
    Link {
        user_id: String,
        session_key: String,
        revision: String,
    },
}

#[derive(Serialize, Deserialize)]
struct Pending {
    issuer: String,
    started: SystemTime,
    force_login: bool,
    intent: Intent,
}

pub(crate) fn enabled(state: &AppState) -> bool {
    !state.config.oidc_providers.is_empty() && state.host.external_identities().is_some()
}

pub(crate) fn provider_forms(state: &AppState, csrf: &Csrf, next: &Next, link: bool) -> String {
    if !enabled(state) {
        return String::new();
    }
    let (purpose, action, button) = if link {
        ("oidc_link", "link", "Link an account at")
    } else {
        ("oidc_login", "login", "Sign in with")
    };
    let password = if link {
        "<label>Current Matrix password<input type=\"password\" name=\"current\" autocomplete=\"current-password\" required></label>"
    } else {
        ""
    };
    let token = hidden("csrf", &csrf.token(state, purpose));
    let fields = format!(
        "{}{}",
        hidden("action", action),
        hidden("next", &next.encode())
    );
    state
        .config
        .oidc_providers
        .iter()
        .map(|p| {
            format!(
                "<form method=\"post\" action=\"{}\">{token}{fields}{password}\n\
                 <button type=\"submit\">{button} {}</button></form>\n",
                esc(&state.path(&format!("oidc/{}/start", p.id))),
                esc(&p.label)
            )
        })
        .collect()
}

fn missing(state: &AppState) -> Response {
    pages::error(
        state,
        StatusCode::NOT_FOUND,
        "Not found",
        "There is nothing here.",
    )
}

async fn confirm(
    state: &AppState,
    host: &dyn ExternalIdentities,
    peer: &Peer,
    user_id: &str,
    form: &Params,
) -> Result<String, Box<Response>> {
    let revision = match host.account_revision(user_id).await {
        Ok(Some(v)) => v,
        Ok(None) => return Err(Box::new(bad_form(state))),
        Err(_) => return Err(Box::new(unavailable(state))),
    };
    match account::confirm_password(state, peer, user_id, form.get("current")).await {
        Ok(()) => Ok(revision),
        Err(Ok(message)) => Err(Box::new(pages::error(
            state,
            StatusCode::BAD_REQUEST,
            "Confirm your password",
            message,
        ))),
        Err(Err(_)) => Err(Box::new(unavailable(state))),
    }
}

/// GET /account/identities
pub(crate) async fn identities(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(host) = state.host.external_identities() else {
        return missing(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Identities).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    let links = match host.linked(&current.user.user_id).await {
        Ok(links) => links,
        Err(_) => return unavailable(&state),
    };
    let mut body = String::new();
    if links.is_empty() {
        body.push_str("<p>You have no linked external accounts.</p>\n");
    }
    for (issuer, subject) in links {
        let label = state
            .config
            .oidc_providers
            .iter()
            .find(|p| p.issuer == issuer)
            .map(|p| p.label.as_str())
            .unwrap_or(&issuer);
        body.push_str(&format!("<form method=\"post\" action=\"{}\"><p>{} &middot; {}</p>\n\
            {}{}{}{}<label>Current Matrix password<input type=\"password\" name=\"current\" autocomplete=\"current-password\" required></label>\n\
            <button type=\"submit\">Disconnect this account</button></form>\n",
            esc(&state.path("account/identities")), esc(label), esc(&subject),
            hidden("csrf", &csrf.token(&state, "oidc_unlink")), hidden("action","unlink"),
            hidden("issuer",&issuer), hidden("subject",&subject)));
    }
    body.push_str(&provider_forms(
        &state,
        &csrf,
        &Next::Account(AccountPage::Identities),
        true,
    ));
    let mut page = account::page(&state, &csrf, &current, "External sign-in", body);
    page.forms_redirect_out = enabled(&state);
    page.render(&state)
}

/// POST /account/identities
pub(crate) async fn unlink(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(host) = state.host.external_identities() else {
        return missing(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Identities).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    if !check_form(&state, &headers, "oidc_unlink", form.get("csrf"))
        || form.get("action") != Some("unlink")
    {
        return bad_form(&state);
    }
    let (Some(issuer), Some(subject)) = (form.get("issuer"), form.get("subject")) else {
        return bad_form(&state);
    };
    let user_id = &current.user.user_id;
    let revision = match confirm(&state, host, &peer, user_id, &form).await {
        Ok(v) => v,
        Err(r) => return *r,
    };
    match host.unlink(user_id, issuer, subject, &revision).await {
        Ok(true) => see_other(&state.path("account/identities")),
        Ok(false) => bad_form(&state),
        Err(_) => unavailable(&state),
    }
}

fn provider<'a>(state: &'a AppState, id: &str) -> Option<&'a OidcProvider> {
    state.config.oidc_providers.iter().find(|p| p.id == id)
}

// RFC 9700 browser binding, with independent HMAC inputs for the store key, PKCE
// verifier and OIDC nonce. The store contains none of those browser credentials.
fn binding(state: &AppState, purpose: &[u8], id: &str, browser: &str, request: &str) -> String {
    crypto::mac_b64(
        &state.key,
        &[
            KIND.as_bytes(),
            purpose,
            id.as_bytes(),
            browser.as_bytes(),
            request.as_bytes(),
        ],
    )
}

/// POST /oidc/{provider}/start
pub(crate) async fn start(
    State(state): State<AppState>,
    Path(id): Path<String>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (Some(host), Some(provider)) = (state.host.external_identities(), provider(&state, &id))
    else {
        return missing(&state);
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    let intent = match form.get("action") {
        Some("login") if check_form(&state, &headers, "oidc_login", form.get("csrf")) => {
            Intent::Login {
                next: Next::parse(form.get("next")).encode(),
            }
        }
        Some("link") if check_form(&state, &headers, "oidc_link", form.get("csrf")) => {
            let current = match account::signed_in(&state, &headers, AccountPage::Identities).await
            {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(session_id) = cookie(&headers, SESSION_COOKIE) else {
                return bad_form(&state);
            };
            let user_id = current.user.user_id;
            let revision = match confirm(&state, host, &peer, &user_id, &form).await {
                Ok(v) => v,
                Err(r) => return *r,
            };
            Intent::Link {
                user_id,
                session_key: crypto::secret_key(&session_id),
                revision,
            }
        }
        _ => return bad_form(&state),
    };
    if state.limits.authorize.check(&peer.0).is_err() {
        return pages::error(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests",
            "Wait a minute and try again.",
        );
    }
    let Some(browser) = cookie(&headers, CSRF_COOKIE).filter(|s| s.len() == 43 && is_ref(s)) else {
        return bad_form(&state);
    };
    let request = crypto::random_secret();
    let derive = |purpose: &[u8]| binding(&state, purpose, &id, &browser, &request);
    let callback = state.url(&format!("oidc/{id}/callback"));
    let force_login = match &intent {
        Intent::Link { .. } => true,
        Intent::Login { next } => {
            let next = Next::parse(Some(next));
            if let Some(req) = next.authorization_request() {
                match crate::authorize::requires_login(&state, req).await {
                    Ok(Some(force)) => force,
                    Ok(None) => return bad_form(&state),
                    Err(_) => return unavailable(&state),
                }
            } else {
                false
            }
        }
    };
    let pending = Pending {
        issuer: provider.issuer.clone(),
        started: state.now(),
        force_login,
        intent,
    };
    let url = match provider
        .authorization_url(
            &callback,
            &request,
            &derive(b"nonce"),
            &derive(b"pkce"),
            force_login,
        )
        .await
    {
        Ok(url) => url,
        Err(_) => return unavailable(&state),
    };
    let expires = pending.started + MAX_TIME.min(state.config.lifetimes.authorization_request);
    match state
        .store
        .insert(KIND, &derive(b"store"), &pending, Some(expires))
        .await
    {
        Ok(true) => see_other(url.as_str()),
        _ => unavailable(&state),
    }
}

fn callback_error(status: StatusCode, text: &'static str) -> Response {
    // The callback URL may contain a code: an error response fetches no stylesheet.
    (status, text).into_response()
}

/// GET /oidc/{provider}/callback
pub(crate) async fn callback(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let mut response = complete(&state, &id, &headers, query.as_deref().unwrap_or("")).await;
    response.headers_mut().insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn complete(state: &AppState, id: &str, headers: &HeaderMap, query: &str) -> Response {
    let invalid = || {
        callback_error(
            StatusCode::BAD_REQUEST,
            "This sign-in request has expired or is invalid. Start again from the sign-in page.",
        )
    };
    let failed = || {
        callback_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "Sign-in is temporarily unavailable.",
        )
    };
    let (Some(host), Some(provider)) = (state.host.external_identities(), provider(state, id))
    else {
        return invalid();
    };
    if query.len() > 8192 {
        return invalid();
    }
    let Ok(params) = Params::parse(query.as_bytes()) else {
        return invalid();
    };
    let Some(request) = params.get("state").filter(|s| s.len() == 43 && is_ref(s)) else {
        return invalid();
    };
    let Some(browser) = cookie(headers, CSRF_COOKIE).filter(|s| s.len() == 43 && is_ref(s)) else {
        return invalid();
    };
    let derive = |purpose: &[u8]| binding(state, purpose, id, &browser, request);
    let pending = match state.store.take::<Pending>(KIND, &derive(b"store")).await {
        Ok(Some(p)) => p,
        Ok(None) => return invalid(),
        Err(_) => return failed(),
    };
    if pending.issuer != provider.issuer
        || params.get("iss").is_some_and(|iss| iss != pending.issuer)
        || params.get("error").is_some()
    {
        return invalid();
    }
    let Some(code) = params.get("code") else {
        return invalid();
    };
    let callback = state.url(&format!("oidc/{id}/callback"));
    let identity = match provider
        .exchange(
            &callback,
            code,
            &derive(b"nonce"),
            &derive(b"pkce"),
            pending.force_login.then_some(pending.started),
        )
        .await
    {
        Ok(identity) if identity.issuer == pending.issuer => identity,
        _ => return invalid(),
    };
    match pending.intent {
        Intent::Link {
            user_id,
            session_key,
            revision,
        } => {
            let Some(session_id) = cookie(headers, SESSION_COOKIE) else {
                return invalid();
            };
            if !crypto::ct_eq(
                crypto::secret_key(&session_id).as_bytes(),
                session_key.as_bytes(),
            ) || !state.config.account_management
            {
                return invalid();
            }
            match session::current(state, headers).await {
                Ok(Some(c)) if c.user.user_id == user_id => {}
                Ok(_) => return invalid(),
                Err(_) => return failed(),
            }
            match host.link(&user_id, &identity, &revision).await {
                Ok(true) => see_other(&state.path("account/identities")),
                Ok(false) => callback_error(
                    StatusCode::CONFLICT,
                    "This identity could not be linked to your account.",
                ),
                Err(_) => failed(),
            }
        }
        Intent::Login { next } => {
            let user = match host.lookup(&identity.issuer, &identity.subject).await {
                Ok(Some(user)) => user,
                Ok(None) => {
                    return callback_error(
                        StatusCode::FORBIDDEN,
                        "This identity is not linked to an active account. Sign in with your password to link it.",
                    );
                }
                Err(_) => return failed(),
            };
            let next = Next::parse(Some(&next));
            let authenticated_for = next.authorization_request().filter(|_| pending.force_login);
            let cookie = match session::start(state, &user.user_id, authenticated_for).await {
                Ok(c) => c,
                Err(_) => return failed(),
            };
            let mut r = see_other(&next.path(state));
            r.headers_mut().append(header::SET_COOKIE, cookie);
            r
        }
    }
}
