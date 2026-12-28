//! An optional CAPTCHA before the registration form. Only the challenge page loads the
//! provider's widget. The proof is one-use and bound to the browser and its registration,
//! and sends at most [`MAILS_PER_PROOF`] registration codes.
use std::{
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use async_trait::async_trait;
use axum::{body::Bytes, extract::State, response::Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::{Deserialize, Serialize};

use crate::{
    crypto,
    error::with_sources,
    form::Params,
    http_util::{Csrf, Peer, check_form, see_other},
    lang::t,
    login::{Next, bad_form, bad_form_back, unavailable},
    pages::{self, Back, Page, alert, esc, hidden},
    state::AppState,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptchaProvider {
    Turnstile,
    Hcaptcha,
    RecaptchaV2,
}

struct Widget {
    class: &'static str,
    script: &'static str,
    field: &'static str,
    verify: &'static str,
    csp: &'static str,
}

impl CaptchaProvider {
    fn widget(self) -> Widget {
        match self {
            Self::Turnstile => Widget {
                class: "cf-turnstile",
                script: "https://challenges.cloudflare.com/turnstile/v0/api.js",
                field: "cf-turnstile-response",
                verify: "https://challenges.cloudflare.com/turnstile/v0/siteverify",
                csp: "script-src https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com",
            },
            Self::Hcaptcha => Widget {
                class: "h-captcha",
                script: "https://js.hcaptcha.com/1/api.js",
                field: "h-captcha-response",
                verify: "https://api.hcaptcha.com/siteverify",
                csp: "script-src https://hcaptcha.com https://*.hcaptcha.com; frame-src https://hcaptcha.com https://*.hcaptcha.com; connect-src https://hcaptcha.com https://*.hcaptcha.com; style-src 'self' https://hcaptcha.com https://*.hcaptcha.com",
            },
            Self::RecaptchaV2 => Widget {
                class: "g-recaptcha",
                script: "https://www.google.com/recaptcha/api.js",
                field: "g-recaptcha-response",
                verify: "https://www.google.com/recaptcha/api/siteverify",
                csp: "script-src https://www.google.com/recaptcha/ https://www.gstatic.com/recaptcha/; frame-src https://www.google.com/recaptcha/ https://recaptcha.google.com/recaptcha/; connect-src https://www.google.com/recaptcha/",
            },
        }
    }
}

/// Server-side siteverify response. Every provider returns the hostname the widget ran on,
/// which must be the issuer's host; Turnstile also returns the action. hCaptcha also binds
/// tokens to the submitted site key.
#[derive(Deserialize)]
pub struct CaptchaVerdict {
    pub success: bool,
    pub hostname: Option<String>,
    pub action: Option<String>,
}

/// Implement this if the host handles calls to the CAPTCHA provider itself. Return an error
/// when validation is unavailable. For hCaptcha include the supplied site key in the
/// siteverify request. The built-in verifier uses each provider's HTTPS API.
#[async_trait]
pub trait CaptchaVerification: Send + Sync {
    async fn verify(&self, site_key: &str, token: &str)
    -> Result<CaptchaVerdict, crate::HostError>;
}

#[derive(Clone)]
pub struct CaptchaConfig {
    provider: CaptchaProvider,
    site_key: String,
    verifier: Arc<dyn CaptchaVerification>,
}

impl fmt::Debug for CaptchaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CaptchaConfig")
            .field("provider", &self.provider)
            .field("site_key", &self.site_key)
            .finish_non_exhaustive()
    }
}

impl CaptchaConfig {
    /// Use the selected provider's hosted widget and siteverify endpoint.
    pub fn new(
        provider: CaptchaProvider,
        site_key: String,
        secret: String,
    ) -> Result<Self, crate::ConfigError> {
        if site_key.trim().is_empty() || secret.trim().is_empty() {
            return Err(crate::ConfigError::RegistrationPolicy(
                "CAPTCHA needs a site key and a secret",
            ));
        }
        let client = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                crate::ConfigError::RegistrationPolicy("CAPTCHA HTTPS transport unavailable")
            })?;
        Ok(Self::with_verifier(
            provider,
            site_key,
            Arc::new(Siteverify {
                provider,
                secret,
                client,
            }),
        ))
    }

    pub fn with_verifier(
        provider: CaptchaProvider,
        site_key: String,
        verifier: Arc<dyn CaptchaVerification>,
    ) -> Self {
        Self {
            provider,
            site_key,
            verifier,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), crate::ConfigError> {
        if self.site_key.trim().is_empty() {
            return Err(crate::ConfigError::RegistrationPolicy(
                "CAPTCHA needs a public site key",
            ));
        }
        Ok(())
    }

    fn accepts(&self, state: &AppState, verdict: &CaptchaVerdict) -> bool {
        let hostname_matches = verdict
            .hostname
            .as_deref()
            .zip(state.config.issuer.host_str())
            .is_some_and(|(issued, actual)| issued.eq_ignore_ascii_case(actual));
        verdict.success
            && match self.provider {
                // Our public site key on another page would otherwise relay solved checks.
                CaptchaProvider::Hcaptcha | CaptchaProvider::RecaptchaV2 => hostname_matches,
                CaptchaProvider::Turnstile => {
                    hostname_matches && verdict.action.as_deref() == Some("register")
                }
            }
    }
}

struct Siteverify {
    provider: CaptchaProvider,
    secret: String,
    client: reqwest::Client,
}

#[async_trait]
impl CaptchaVerification for Siteverify {
    async fn verify(
        &self,
        site_key: &str,
        token: &str,
    ) -> Result<CaptchaVerdict, crate::HostError> {
        let mut fields = vec![("secret", self.secret.as_str()), ("response", token)];
        if self.provider == CaptchaProvider::Hcaptcha {
            fields.push(("sitekey", site_key));
        }
        let failure = |why: &str| {
            crate::HostError::Failed(format!("the CAPTCHA service did not answer: {why}"))
        };
        let interrupted = |e: reqwest::Error| failure(&with_sources(&e));
        let mut reply = self
            .client
            .post(self.provider.widget().verify)
            .form(&fields)
            .send()
            .await
            .map_err(interrupted)?
            .error_for_status()
            .map_err(interrupted)?;
        if reply
            .content_length()
            .is_some_and(|len| len > MAX_VERDICT as u64)
        {
            return Err(failure("its answer is too long"));
        }
        let mut body = Vec::new();
        while let Some(chunk) = reply.chunk().await.map_err(interrupted)? {
            if chunk.len() > MAX_VERDICT - body.len() {
                return Err(failure("its answer is too long"));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|e| failure(&e.to_string()))
    }
}

/// The largest siteverify response read.
const MAX_VERDICT: usize = 64 * 1024;

const KIND: &str = "registration_captcha";
const TTL: Duration = Duration::from_secs(600);
/// How many registration codes one solved check may send. Each further code needs another
/// check: a copied browser cookie cannot send codes to any number of addresses.
pub(crate) const MAILS_PER_PROOF: u32 = 3;

/// A solved check of one browser, for one registration.
#[derive(Serialize, Deserialize)]
struct Proof {
    /// Registration codes sent with it.
    mails: u32,
    /// When it expires (Unix seconds): ten minutes after the check, or when the last code it
    /// sent expires, whichever is later, so that the code can still be used.
    expires_at: u64,
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn at(unix: u64) -> Option<SystemTime> {
    Some(UNIX_EPOCH + Duration::from_secs(unix))
}

fn proof_key(state: &AppState, config: &CaptchaConfig, csrf: &Csrf, next: &Next) -> String {
    crypto::mac_b64(
        &state.key,
        &[
            KIND.as_bytes(),
            config.provider.widget().class.as_bytes(),
            config.site_key.as_bytes(),
            csrf.cookie.as_bytes(),
            next.encode().as_bytes(),
        ],
    )
}

fn challenge(state: &AppState, config: &CaptchaConfig, csrf: Csrf, next: &Next) -> Response {
    challenge_page(state, config, csrf, next, None, StatusCode::OK)
}

/// The challenge, with what went wrong with the last answer if it was refused.
fn challenge_page(
    state: &AppState,
    config: &CaptchaConfig,
    csrf: Csrf,
    next: &Next,
    error: Option<&str>,
    status: StatusCode,
) -> Response {
    let widget = config.provider.widget();
    let action = if config.provider == CaptchaProvider::Turnstile {
        " data-action=\"register\""
    } else {
        ""
    };
    let body = format!(
        "<script async defer src=\"{}\"></script>\n{}\
        <form method=\"post\" action=\"{}\">{}{}\n\
        <div class=\"{}\" data-sitekey=\"{}\"{}></div>\n\
        <noscript><p>{}</p></noscript>\n\
        <button type=\"submit\">{}</button></form>",
        widget.script,
        alert(error),
        esc(&state.path("register/captcha")),
        hidden("csrf", &csrf.token(state, KIND)),
        hidden("next", &next.encode()),
        widget.class,
        esc(&config.site_key),
        action,
        t!("Enable JavaScript to complete this registration check."),
        t!("Continue"),
    );
    let mut res = Page::new(t!("Complete the registration check"), body)
        .status(status)
        .cookie(csrf.set)
        .render(state);
    let style = if config.provider == CaptchaProvider::Hcaptcha {
        ""
    } else {
        "; style-src 'self'"
    };
    let csp = format!(
        "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; {}{}",
        widget.csp, style
    );
    res.headers_mut().insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_str(&csp)
            .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'")),
    );
    res
}

pub(crate) async fn gate(state: &AppState, headers: &HeaderMap, next: &Next) -> Option<Response> {
    let config = state.config.registration_policy.captcha.as_ref()?;
    let csrf = Csrf::of(state, headers);
    match state
        .store
        .get::<Proof>(KIND, &proof_key(state, config, &csrf, next))
        .await
    {
        Ok(Some(_)) => None,
        Ok(None) => Some(challenge(state, config, csrf, next)),
        Err(e) => Some(unavailable(state, e)),
    }
}

/// Counts a registration code against the browser's proof, which then lives at least until
/// `code_expires`. Without a proof, or once it has sent [`MAILS_PER_PROOF`] codes, the
/// challenge again.
pub(crate) async fn spend_mail(
    state: &AppState,
    headers: &HeaderMap,
    next: &Next,
    code_expires: SystemTime,
) -> Option<Response> {
    let config = state.config.registration_policy.captcha.as_ref()?;
    let csrf = Csrf::of(state, headers);
    let key = proof_key(state, config, &csrf, next);
    loop {
        let read = match state.store.get::<Proof>(KIND, &key).await {
            Ok(Some(read)) if read.value.mails < MAILS_PER_PROOF => read,
            Ok(_) => return Some(challenge(state, config, csrf, next)),
            Err(e) => return Some(unavailable(state, e)),
        };
        let spent = Proof {
            mails: read.value.mails + 1,
            expires_at: read.value.expires_at.max(unix(code_expires)),
        };
        match state
            .store
            .replace(KIND, &key, &read.raw, &spent, at(spent.expires_at))
            .await
        {
            Ok(true) => return None,
            // another request of this browser counted first: count again
            Ok(false) => {}
            Err(e) => return Some(unavailable(state, e)),
        }
    }
}

pub(crate) async fn consume(
    state: &AppState,
    headers: &HeaderMap,
    next: &Next,
) -> Option<Response> {
    let config = state.config.registration_policy.captcha.as_ref()?;
    let csrf = Csrf::of(state, headers);
    match state
        .store
        .take::<Proof>(KIND, &proof_key(state, config, &csrf, next))
        .await
    {
        Ok(Some(_)) => None,
        Ok(None) => Some(challenge(state, config, csrf, next)),
        Err(e) => Some(unavailable(state, e)),
    }
}

pub(crate) async fn submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(config) = state
        .config
        .registration_policy
        .captcha
        .as_ref()
        .filter(|_| state.config.registration)
    else {
        return pages::not_found(&state);
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    let next = Next::parse(form.get("next"));
    if !check_form(&state, &headers, KIND, form.get("csrf")) {
        return bad_form_back(
            &state,
            Back::register(&state, &next, t!("Back to registration")),
        );
    }
    // the challenge again, to solve anew: the widget has no field to tie the error to
    let again = |message: &str, status: StatusCode| {
        let csrf = Csrf::of(&state, &headers);
        challenge_page(&state, config, csrf, &next, Some(message), status)
    };
    if state.limits.authorize.check(&peer.0).is_err() {
        return again(
            t!("Too many attempts. Wait a minute, then complete the check again."),
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let unsolved = t!("The registration check was not completed. Complete it again.");
    let Some(token) = form
        .get(config.provider.widget().field)
        .filter(|s| s.len() <= 8192)
    else {
        return again(unsolved, StatusCode::BAD_REQUEST);
    };
    match config.verifier.verify(&config.site_key, token).await {
        Ok(v) if config.accepts(&state, &v) => {}
        Ok(_) => return again(unsolved, StatusCode::BAD_REQUEST),
        Err(e) => return unavailable(&state, e),
    }
    // Some services only converge on single-use after a brief delay. Enforce it in our store too.
    let expires = Some(state.now() + TTL);
    match state
        .store
        .insert(
            "captcha_redeemed",
            &crypto::secret_key(token),
            &true,
            expires,
        )
        .await
    {
        Ok(true) => {}
        // a used answer: of a form sent twice, or replayed
        Ok(false) => return again(unsolved, StatusCode::BAD_REQUEST),
        Err(e) => return unavailable(&state, e),
    }
    let csrf = Csrf::of(&state, &headers);
    if let Err(e) = renew(&state, &proof_key(&state, config, &csrf, &next)).await {
        return unavailable(&state, e);
    }
    see_other(&next.register_path(&state))
}

/// Stores a fresh proof after a solved check: it may send [`MAILS_PER_PROOF`] codes again,
/// and keeps the expiry of the proof it replaces if that is later.
async fn renew(state: &AppState, key: &str) -> Result<(), crate::StoreError> {
    let expires_at = unix(state.now() + TTL);
    loop {
        let saved = match state.store.0.get(KIND, key).await? {
            Some(raw) => {
                let old = serde_json::from_slice::<Proof>(&raw).map_or(0, |p| p.expires_at);
                let proof = Proof {
                    mails: 0,
                    expires_at: expires_at.max(old),
                };
                state
                    .store
                    .replace(KIND, key, &raw, &proof, at(proof.expires_at))
                    .await?
            }
            None => {
                let proof = Proof {
                    mails: 0,
                    expires_at,
                };
                state
                    .store
                    .insert(KIND, key, &proof, at(expires_at))
                    .await?
            }
        };
        if saved {
            return Ok(());
        }
    }
}
