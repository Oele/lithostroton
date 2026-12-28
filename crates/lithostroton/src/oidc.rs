//! Sign in with an upstream OpenID Connect provider, or link its identity to a local
//! account after confirming that account's password. The homeserver owns the mapping.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::{
    body::Bytes,
    extract::{Path, RawQuery, State},
    response::Response,
};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    HostError, OidcProvider, User, VerifiedIdentity, account, crypto,
    error::Logged,
    form::Params,
    http_util::{CSRF_COOKIE, Csrf, Peer, SESSION_COOKIE, check_form, cookie, see_other},
    lang::t,
    login::{AccountPage, Next, bad_form, bad_form_back, is_ref, unavailable},
    pages::{self, Back, FormError, esc, field, form_alert, hidden},
    session::{self, Current},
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

/// A random value for each sign-in or link, bound into it, that only the browser that started
/// it holds. The `__Secure-` CSRF cookie alone does not do: a sibling subdomain can set it
/// (cookie tossing) to the value of an attacker's own browser, and the callback is a
/// cross-site navigation. Only this host can set a `__Host-` cookie.
const FLOW_COOKIE: &str = "__Host-lithostroton-oidc";

/// A `Set-Cookie` for [`FLOW_COOKIE`]: a `__Host-` cookie is `Secure`, for `Path=/` and has no
/// `Domain`. `SameSite=Lax`: the provider's redirect back to the callback is a top-level
/// navigation from another site.
fn flow_cookie(value: &str, max_age: u64) -> HeaderValue {
    // the value is ours: base64url
    HeaderValue::from_str(&format!(
        "{FLOW_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static(""))
}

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

/// The forms that sign in with each provider, or with `link` link an account at it after
/// confirming the Matrix password; `error` is the page's error, for those password fields.
pub(crate) fn provider_forms(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    link: bool,
    error: Option<FormError>,
) -> String {
    if !enabled(state) {
        return String::new();
    }
    let (purpose, action) = if link {
        ("oidc_link", "link")
    } else {
        ("oidc_login", "login")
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
            let provider = esc(&p.label);
            let button = format!(
                "<button type=\"submit\">{}</button>",
                if link {
                    t!("Link an account at {provider}", provider = provider)
                } else {
                    t!("Sign in with {provider}", provider = provider)
                }
            );
            // below a password field, the button keeps the distance of the other forms' buttons
            let (password, button) = if link {
                (
                    password_field(&format!("link-{}", p.id), error),
                    format!("<div class=\"actions\">{button}</div>"),
                )
            } else {
                (String::new(), button)
            };
            format!(
                "<form method=\"post\" action=\"{}\">{token}{fields}{password}{button}</form>\n",
                esc(&state.path(&format!("oidc/{}/start", p.id))),
            )
        })
        .collect()
}

/// The Matrix password field of a form, with an ID of its own: `<form>-current`, tied to the
/// page's error if that is about it.
fn password_field(form: &str, error: Option<FormError>) -> String {
    let id = format!("{form}-current");
    format!(
        "<label for=\"{id}\">{label}</label>\n\
         <input type=\"password\" id=\"{id}\" name=\"current\" autocomplete=\"current-password\" \
         required{attrs}>\n",
        label = t!("Current Matrix password"),
        attrs = field(error, &id, None, false),
        id = esc(&id),
    )
}

/// The link back to the identities page.
fn identities_back(state: &AppState) -> Back {
    Back::to(
        state,
        &Next::Account(AccountPage::Identities),
        t!("Back to External sign-in"),
    )
}

/// Why the Matrix password of a form was not confirmed: a message for the form, or the
/// response to send instead.
enum Unconfirmed {
    Message(&'static str),
    Response(Box<Response>),
}

async fn confirm(
    state: &AppState,
    host: &dyn ExternalIdentities,
    peer: &Peer,
    user_id: &str,
    form: &Params,
) -> Result<String, Unconfirmed> {
    let revision = match host.account_revision(user_id).await {
        Ok(Some(v)) => v,
        Ok(None) => {
            return Err(Unconfirmed::Response(Box::new(bad_form_back(
                state,
                identities_back(state),
            ))));
        }
        Err(e) => return Err(Unconfirmed::Response(Box::new(unavailable(state, e)))),
    };
    match account::confirm_password(state, peer, user_id, form.get("current")).await {
        Ok(()) => Ok(revision),
        Err(Ok(message)) => Err(Unconfirmed::Message(message)),
        Err(Err(e)) => Err(Unconfirmed::Response(Box::new(unavailable(state, e)))),
    }
}

/// The identities page: the linked accounts, each with a form that disconnects it, and the
/// forms that link one. With the error of a refused form, if there is one.
fn identities_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    links: Vec<(String, String)>,
    error: Option<FormError>,
) -> pages::Page {
    let mut body = form_alert(error);
    if links.is_empty() {
        body.push_str(&format!(
            "<p>{}</p>\n",
            t!("You have no linked external accounts.")
        ));
    }
    for (n, (issuer, subject)) in links.into_iter().enumerate() {
        let label = state
            .config
            .oidc_providers
            .iter()
            .find(|p| p.issuer == issuer)
            .map(|p| p.label.as_str())
            .unwrap_or(&issuer);
        body.push_str(&format!(
            "<form method=\"post\" action=\"{}\"><p>{} &middot; {}</p>\n\
            {}{}{}{}{}<div class=\"actions\"><button type=\"submit\">{}</button></div></form>\n",
            esc(&state.path("account/identities")),
            esc(label),
            esc(&subject),
            hidden("csrf", &csrf.token(state, "oidc_unlink")),
            hidden("action", "unlink"),
            hidden("issuer", &issuer),
            hidden("subject", &subject),
            password_field(&format!("unlink-{n}"), error),
            t!("Disconnect this account")
        ));
    }
    body.push_str(&provider_forms(
        state,
        csrf,
        &Next::Account(AccountPage::Identities),
        true,
        error,
    ));
    let mut page = account::page(state, csrf, current, t!("External sign-in"), body);
    page.forms_redirect_out = enabled(state);
    page
}

/// GET /account/identities
pub(crate) async fn identities(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(host) = state.host.external_identities() else {
        return pages::not_found(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Identities).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    let links = match host.linked(&current.user.user_id).await {
        Ok(links) => links,
        Err(e) => return unavailable(&state, e),
    };
    identities_page(&state, &csrf, &current, links, None).render(&state)
}

/// What a refused form of the identities page was about.
enum Refusal<'a> {
    /// The password of the form that disconnects this issuer's subject.
    Unlink { issuer: &'a str, subject: &'a str },
    /// The password of the form that links an account at the provider with this ID.
    Link(&'a str),
    /// The whole page.
    Page,
}

/// The identities page again after a refused form, with `message` tied to what it is about.
async fn identities_refused(
    state: &AppState,
    host: &dyn ExternalIdentities,
    headers: &HeaderMap,
    current: &Current,
    refusal: Refusal<'_>,
    message: &str,
    status: StatusCode,
) -> Response {
    let links = match host.linked(&current.user.user_id).await {
        Ok(links) => links,
        Err(e) => return unavailable(state, e),
    };
    // the form's password field, by the place of its link on the page, or the provider's ID
    let field = match refusal {
        Refusal::Unlink { issuer, subject } => links
            .iter()
            .position(|(i, s)| i == issuer && s == subject)
            .map(|n| format!("unlink-{n}-current")),
        Refusal::Link(provider) => Some(format!("link-{provider}-current")),
        Refusal::Page => None,
    };
    let fields = field.as_deref().map(|f| [f]);
    let error = match &fields {
        Some(fields) => FormError::about(fields, message),
        None => FormError::form(message),
    };
    let csrf = Csrf::of(state, headers);
    identities_page(state, &csrf, current, links, Some(error))
        .status(status)
        .render(state)
}

/// POST /account/identities
pub(crate) async fn unlink(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(host) = state.host.external_identities() else {
        return pages::not_found(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Identities).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form_back(&state, identities_back(&state));
    };
    if !check_form(&state, &headers, "oidc_unlink", form.get("csrf"))
        || form.get("action") != Some("unlink")
    {
        return bad_form_back(&state, identities_back(&state));
    }
    let (Some(issuer), Some(subject)) = (form.get("issuer"), form.get("subject")) else {
        return bad_form_back(&state, identities_back(&state));
    };
    let user_id = &current.user.user_id;
    let revision = match confirm(&state, host, &peer, user_id, &form).await {
        Ok(v) => v,
        Err(Unconfirmed::Message(message)) => {
            let refusal = Refusal::Unlink { issuer, subject };
            return identities_refused(
                &state,
                host,
                &headers,
                &current,
                refusal,
                message,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(Unconfirmed::Response(r)) => return *r,
    };
    match host.unlink(user_id, issuer, subject, &revision).await {
        Ok(true) => see_other(&state.path("account/identities")),
        // the same for a link that is gone and one that was never this account's
        Ok(false) => {
            identities_refused(
                &state,
                host,
                &headers,
                &current,
                Refusal::Page,
                t!(
                    "That external account could not be disconnected. It may be disconnected \
                 already: check the list and try again."
                ),
                StatusCode::BAD_REQUEST,
            )
            .await
        }
        Err(e) => unavailable(&state, e),
    }
}

fn provider<'a>(state: &'a AppState, id: &str) -> Option<&'a OidcProvider> {
    state.config.oidc_providers.iter().find(|p| p.id == id)
}

/// The browser's cookies that a flow is bound to: the CSRF cookie and the flow cookie.
struct Browser {
    csrf: String,
    flow: String,
}

// RFC 9700 browser binding, with independent HMAC inputs for the store key, PKCE
// verifier and OIDC nonce. The store contains none of those browser credentials.
fn binding(state: &AppState, purpose: &[u8], id: &str, browser: &Browser, request: &str) -> String {
    crypto::mac_b64(
        &state.key,
        &[
            KIND.as_bytes(),
            purpose,
            id.as_bytes(),
            browser.csrf.as_bytes(),
            browser.flow.as_bytes(),
            request.as_bytes(),
        ],
    )
}

/// A cookie of ours: 43 characters of base64url.
fn our_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    cookie(headers, name).filter(|s| s.len() == 43 && is_ref(s))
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
        return pages::not_found(&state);
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    let next = Next::parse(form.get("next"));
    // a refused form goes back to its page: the identities page for a link, else the sign-in
    // page, which keeps the authorization request it was for
    let back = || match form.get("action") {
        Some("link") => identities_back(&state),
        _ => Back::login(&state, &next, t!("Back to sign-in")),
    };
    let (intent, current) = match form.get("action") {
        Some("login") if check_form(&state, &headers, "oidc_login", form.get("csrf")) => (
            Intent::Login {
                next: next.encode(),
            },
            None,
        ),
        Some("link") if check_form(&state, &headers, "oidc_link", form.get("csrf")) => {
            let current = match account::signed_in(&state, &headers, AccountPage::Identities).await
            {
                Ok(c) => c,
                Err(r) => return r,
            };
            let Some(session_id) = cookie(&headers, SESSION_COOKIE) else {
                return bad_form_back(&state, back());
            };
            let user_id = current.user.user_id.clone();
            let revision = match confirm(&state, host, &peer, &user_id, &form).await {
                Ok(v) => v,
                Err(Unconfirmed::Message(message)) => {
                    return identities_refused(
                        &state,
                        host,
                        &headers,
                        &current,
                        Refusal::Link(&id),
                        message,
                        StatusCode::BAD_REQUEST,
                    )
                    .await;
                }
                Err(Unconfirmed::Response(r)) => return *r,
            };
            let intent = Intent::Link {
                user_id,
                session_key: crypto::secret_key(&session_id),
                revision,
            };
            (intent, Some(current))
        }
        _ => return bad_form_back(&state, back()),
    };
    if state.limits.authorize.check(&peer.0).is_err() {
        let wait = t!("Too many requests. Wait a minute and try again.");
        let status = StatusCode::TOO_MANY_REQUESTS;
        return match &current {
            Some(current) => {
                identities_refused(&state, host, &headers, current, Refusal::Page, wait, status)
                    .await
            }
            None => pages::error_back(&state, status, t!("Too many requests"), wait, back()),
        };
    }
    let Some(csrf) = our_cookie(&headers, CSRF_COOKIE) else {
        return bad_form_back(&state, back());
    };
    let browser = Browser {
        csrf,
        flow: crypto::random_secret(),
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
                    // nothing to go back to here: the application starts a new request
                    Ok(None) => {
                        return pages::error(
                            &state,
                            StatusCode::BAD_REQUEST,
                            t!("This sign-in request has expired"),
                            t!("Go back to the application and start signing in again."),
                        );
                    }
                    Err(e) => return unavailable(&state, e),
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
            pending.started,
        )
        .await
    {
        Ok(url) => url,
        Err(e) => return unavailable(&state, e),
    };
    let lifetime = MAX_TIME.min(state.config.lifetimes.authorization_request);
    match state
        .store
        .insert(
            KIND,
            &derive(b"store"),
            &pending,
            Some(pending.started + lifetime),
        )
        .await
    {
        Ok(true) => {
            let mut r = see_other(url.as_str());
            r.headers_mut().append(
                header::SET_COOKIE,
                flow_cookie(&browser.flow, lifetime.as_secs()),
            );
            r
        }
        Ok(false) => unavailable(&state, "the key of a new external sign-in is taken"),
        Err(e) => unavailable(&state, e),
    }
}

/// The page of a callback that is not completed. The callback's URL may hold a code: the page
/// loads no stylesheet and sends no referrer. `back` is where the flow started, once it is
/// known.
fn callback_error(
    state: &AppState,
    status: StatusCode,
    title: &str,
    message: &str,
    back: Option<Back>,
) -> Response {
    let mut page = pages::error_page(title, message, back).status(status);
    page.url_holds_secret = true;
    page.render(state)
}

/// A callback of no flow this browser started (or one that is over): there is no telling
/// where it began.
fn unknown_flow(state: &AppState) -> Response {
    callback_error(
        state,
        StatusCode::BAD_REQUEST,
        t!("This sign-in has expired"),
        t!(
            "This sign-in request has expired or is not valid. Go back to the application or page \
         where you started, and try again."
        ),
        None,
    )
}

/// GET /oidc/{provider}/callback
pub(crate) async fn callback(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Response {
    let mut response = complete(&state, &id, &headers, query.as_deref().unwrap_or("")).await;
    let h = response.headers_mut();
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    // a flow is completed once, or not at all
    if cookie(&headers, FLOW_COOKIE).is_some() {
        h.append(header::SET_COOKIE, flow_cookie("", 0));
    }
    response
}

async fn complete(state: &AppState, id: &str, headers: &HeaderMap, query: &str) -> Response {
    let (Some(host), Some(provider)) = (state.host.external_identities(), provider(state, id))
    else {
        return unknown_flow(state);
    };
    // the provider's ID is the operator's; the reasons are ours
    let invalid = |reason: &'static str| {
        tracing::warn!(provider = %id, reason, "external sign-in refused");
        unknown_flow(state)
    };
    if query.len() > 8192 {
        return invalid("query too long");
    }
    let Ok(params) = Params::parse(query.as_bytes()) else {
        return invalid("malformed query");
    };
    let Some(request) = params.get("state").filter(|s| s.len() == 43 && is_ref(s)) else {
        return invalid("no state");
    };
    let (Some(csrf), Some(flow)) = (
        our_cookie(headers, CSRF_COOKIE),
        our_cookie(headers, FLOW_COOKIE),
    ) else {
        return invalid("browser cookies missing");
    };
    let browser = Browser { csrf, flow };
    let derive = |purpose: &[u8]| binding(state, purpose, id, &browser, request);
    let pending = match state.store.take::<Pending>(KIND, &derive(b"store")).await {
        Ok(Some(p)) => p,
        Ok(None) => return invalid("no such flow for this browser"),
        Err(e) => {
            let Logged = e.into();
            tracing::warn!(provider = %id, reason = "store error", "external sign-in failed");
            return callback_error(
                state,
                StatusCode::SERVICE_UNAVAILABLE,
                t!("Sign-in is temporarily unavailable"),
                t!("The server could not complete this. Try again in a moment."),
                None,
            );
        }
    };
    // From here the flow is known, and the page goes back to where it started: the sign-in
    // page with the request it was for, or the identities page.
    let (title, again, origin) = match &pending.intent {
        Intent::Login { next } => (
            t!("Sign-in was not completed"),
            t!("Start again from the sign-in page."),
            Back::login(state, &Next::parse(Some(next)), t!("Back to sign-in")),
        ),
        Intent::Link { .. } => (
            t!("The account was not linked"),
            t!("Start again from the External sign-in page of your account."),
            identities_back(state),
        ),
    };
    let back = || Some(origin.clone());
    let rejected = || {
        callback_error(
            state,
            StatusCode::BAD_REQUEST,
            title,
            &t!(
                "The answer of the identity provider was refused, or it came too late. {again}",
                again = again
            ),
            back(),
        )
    };
    let refused = |reason: &'static str| {
        tracing::warn!(provider = %id, reason, "external sign-in refused");
        rejected()
    };
    let failed = |reason: &'static str, _: Logged| {
        tracing::warn!(provider = %id, reason, "external sign-in failed");
        callback_error(
            state,
            StatusCode::SERVICE_UNAVAILABLE,
            t!("Sign-in is temporarily unavailable"),
            t!("The server could not complete this. Try again in a moment."),
            back(),
        )
    };
    if let Some(error) = params.get("error") {
        // an error code is ASCII without spaces (RFC 6749 section 4.1.2.1)
        let error = if is_ref(error) { error } else { "malformed" };
        tracing::warn!(provider = %id, error, "the identity provider returned an error");
        return callback_error(
            state,
            StatusCode::BAD_REQUEST,
            title,
            &t!(
                "The identity provider did not confirm who you are. {again}",
                again = again
            ),
            back(),
        );
    }
    if pending.issuer != provider.issuer {
        return refused("provider's issuer changed");
    }
    if params.get("iss").is_some_and(|iss| iss != pending.issuer) {
        return refused("iss parameter mismatch");
    }
    let Some(code) = params.get("code") else {
        return refused("no code");
    };
    let callback = state.url(&format!("oidc/{id}/callback"));
    // the provider logs why an exchange or ID token failed
    let identity = match provider
        .exchange(
            &callback,
            code,
            &derive(b"nonce"),
            &derive(b"pkce"),
            pending.force_login.then_some(pending.started),
            state.now(),
        )
        .await
    {
        Ok(identity) if identity.issuer == pending.issuer => identity,
        Ok(_) => return refused("ID token issuer mismatch"),
        Err(_) => return rejected(),
    };
    match pending.intent {
        Intent::Link {
            user_id,
            session_key,
            revision,
        } => {
            let Some(session_id) = cookie(headers, SESSION_COOKIE) else {
                return refused("link without a browser session");
            };
            if !crypto::ct_eq(
                crypto::secret_key(&session_id).as_bytes(),
                session_key.as_bytes(),
            ) || !state.config.account_management
            {
                return refused("link from another browser session");
            }
            match session::current(state, headers).await {
                Ok(Some(c)) if c.user.user_id == user_id => {}
                Ok(_) => return refused("link for a user no longer signed in"),
                Err(e) => return failed("session error", e.into()),
            }
            match host.link(&user_id, &identity, &revision).await {
                Ok(true) => {
                    tracing::info!(user_id, provider = %id, "external identity linked");
                    see_other(&state.path("account/identities"))
                }
                Ok(false) => {
                    tracing::warn!(
                        user_id,
                        provider = %id,
                        reason = "credentials changed or identity linked to another account",
                        "external identity not linked"
                    );
                    callback_error(
                        state,
                        StatusCode::CONFLICT,
                        title,
                        &t!(
                            "This identity could not be linked to your account. {again} If it \
                             fails again, the identity may be linked to another account.",
                            again = again
                        ),
                        back(),
                    )
                }
                Err(e) => failed("homeserver error", e.into()),
            }
        }
        Intent::Login { next } => {
            let user = match host.lookup(&identity.issuer, &identity.subject).await {
                Ok(Some(user)) => user,
                Ok(None) => {
                    tracing::info!(provider = %id, "sign-in with an identity that is not linked");
                    return callback_error(
                        state,
                        StatusCode::FORBIDDEN,
                        t!("This identity is not linked"),
                        t!(
                            "This identity is not linked to an active account. Sign in with your \
                         password, then link it on the External sign-in page of your account."
                        ),
                        back(),
                    );
                }
                Err(e) => return failed("homeserver error", e.into()),
            };
            let next = Next::parse(Some(&next));
            let authenticated_for = next.authorization_request().filter(|_| pending.force_login);
            let cookie = match session::start(state, &user.user_id, authenticated_for).await {
                Ok(c) => c,
                Err(e) => return failed("session error", e.into()),
            };
            tracing::info!(user_id = %user.user_id, provider = %id, "signed in with an external identity");
            let mut r = see_other(&next.path(state));
            r.headers_mut().append(header::SET_COOKIE, cookie);
            r
        }
    }
}
