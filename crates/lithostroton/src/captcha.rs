//! An optional CAPTCHA before the registration form. Only the challenge page loads the
//! provider's widget. The proof is one-use and bound to the browser and its registration.
use std::{fmt, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{body::Bytes, extract::State, response::Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde::Deserialize;

use crate::{
    crypto,
    form::Params,
    http_util::{Csrf, Peer, check_form, see_other},
    login::{Next, bad_form, unavailable},
    pages::{self, Page, esc, hidden},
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

/// Server-side siteverify response. hCaptcha binds tokens to the submitted site key.
/// Turnstile and reCAPTCHA return the hostname, and Turnstile also returns the action.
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
                CaptchaProvider::Hcaptcha => true,
                CaptchaProvider::RecaptchaV2 => hostname_matches,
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
        let failure = || crate::HostError::Failed("the CAPTCHA service is unavailable".into());
        let reply = self
            .client
            .post(self.provider.widget().verify)
            .form(&fields)
            .send()
            .await
            .map_err(|_| failure())?
            .error_for_status()
            .map_err(|_| failure())?;
        reply.json().await.map_err(|_| failure())
    }
}

const KIND: &str = "registration_captcha";
const TTL: Duration = Duration::from_secs(600);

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
    let widget = config.provider.widget();
    let action = if config.provider == CaptchaProvider::Turnstile {
        " data-action=\"register\""
    } else {
        ""
    };
    let body = format!(
        "<script async defer src=\"{}\"></script>\n\
        <form method=\"post\" action=\"{}\">{}{}\n\
        <div class=\"{}\" data-sitekey=\"{}\"{}></div>\n\
        <noscript><p>Enable JavaScript to complete this registration check.</p></noscript>\n\
        <button type=\"submit\">Continue</button></form>",
        widget.script,
        esc(&state.path("register/captcha")),
        hidden("csrf", &csrf.token(state, KIND)),
        hidden("next", &next.encode()),
        widget.class,
        esc(&config.site_key),
        action
    );
    let mut res = Page::new("Complete the registration check", body)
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
        .get::<bool>(KIND, &proof_key(state, config, &csrf, next))
        .await
    {
        Ok(Some(r)) if r.value => None,
        Ok(_) => Some(challenge(state, config, csrf, next)),
        Err(_) => Some(unavailable(state)),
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
        .take::<bool>(KIND, &proof_key(state, config, &csrf, next))
        .await
    {
        Ok(Some(true)) => None,
        Ok(_) => Some(challenge(state, config, csrf, next)),
        Err(_) => Some(unavailable(state)),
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
        return pages::error(
            &state,
            StatusCode::NOT_FOUND,
            "Not found",
            "There is nothing here.",
        );
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    if !check_form(&state, &headers, KIND, form.get("csrf")) {
        return bad_form(&state);
    }
    if state.limits.authorize.check(&peer.0).is_err() {
        return pages::error(
            &state,
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts",
            "Try again later.",
        );
    }
    let Some(token) = form
        .get(config.provider.widget().field)
        .filter(|s| s.len() <= 8192)
    else {
        return bad_form(&state);
    };
    match config.verifier.verify(&config.site_key, token).await {
        Ok(v) if config.accepts(&state, &v) => {}
        Ok(_) => {
            return pages::error(
                &state,
                StatusCode::BAD_REQUEST,
                "Registration check failed",
                "Go back and complete the check again.",
            );
        }
        Err(_) => return unavailable(&state),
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
        Ok(false) => return bad_form(&state),
        Err(_) => return unavailable(&state),
    }
    let next = Next::parse(form.get("next"));
    let csrf = Csrf::of(&state, &headers);
    if state
        .store
        .insert(
            KIND,
            &proof_key(&state, config, &csrf, &next),
            &true,
            expires,
        )
        .await
        .is_err()
    {
        return unavailable(&state);
    }
    see_other(&next.register_path(&state))
}
