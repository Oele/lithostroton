//! Email ownership checks before creating an account. Bind the latest code to the
//! original browser and normalized mailbox, without storing the address or a working code.

use axum::{body::Bytes, extract::State, response::Response};
use http::{HeaderMap, StatusCode};

use crate::{
    crypto,
    email::{EmailCode, EmailVerification, MailPurpose, allow_mail, normalize_address},
    form::Params,
    host::HostError,
    http_util::{Csrf, Peer, check_form},
    lang::t,
    login::{Next, bad_form_back, register_after_code, register_mail_refused, unavailable},
    pages::{self, Back, FormError, esc, field, hidden},
    state::AppState,
    store::StoreError,
};

const KIND: &str = "registration_email";

fn key(state: &AppState, csrf: &Csrf, address: &str) -> String {
    crypto::mac_b64(
        &state.key,
        &[KIND.as_bytes(), csrf.cookie.as_bytes(), address.as_bytes()],
    )
}

/// The IDs of the fields of the mail request form that its refusals are about.
pub(crate) const SEND_FIELDS: &[&str] = &["send-email"];

/// The form that sends the email code, as the registration page shows it.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum SendEmail<'a> {
    /// As new: no code was asked for on this page.
    #[default]
    Empty,
    /// Refused: it keeps the address as it was typed, which the page's error is about.
    Refused(Option<&'a str>),
    /// A code went to this address: the account form holds it too, so that the user enters
    /// only the code with the rest of the account, and the page says where the code went.
    Sent(&'a str),
}

impl<'a> SendEmail<'a> {
    /// The address a code just went to.
    pub(crate) fn sent_to(self) -> Option<&'a str> {
        match self {
            SendEmail::Sent(address) => Some(address),
            SendEmail::Empty | SendEmail::Refused(_) => None,
        }
    }
}

/// The ID of the message that says where the registration code went.
const SENT: &str = "email-sent";

/// The mail request is a separate form: it sends no password or registration token. It holds
/// the address a code went to, to send another code or change it, or after it was refused, the
/// address as it was typed.
pub(crate) fn fields(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    error: Option<FormError>,
    send: SendEmail,
) -> String {
    if !state.config.registration_policy.requires_email() {
        return String::new();
    }
    let (address, sent) = match send {
        SendEmail::Empty => (None, String::new()),
        SendEmail::Refused(typed) => (typed, String::new()),
        SendEmail::Sent(address) => (
            Some(address),
            format!(
                "<p role=\"status\" id=\"{SENT}\">{}</p>\n",
                t!(
                    "Check the inbox of <strong>{address}</strong> for a registration code, and \
                     enter it below in this browser. If you ask for another code, use the most \
                     recent one.",
                    address = esc(address)
                )
            ),
        ),
    };
    format!(
        "<h2>{}</h2>\n{sent}\
        <form method=\"post\" action=\"{}\">{}{}\n\
        <label for=\"send-email\">{}</label>\n\
        <input type=\"email\" id=\"send-email\" name=\"email\" value=\"{}\" autocomplete=\"email\" required{}>\n\
        <div class=\"actions\"><button type=\"submit\">{}</button></div></form>\n",
        t!("Verify your email address"),
        esc(&state.path("register/email")),
        hidden("csrf", &csrf.token(state, "register_email")),
        hidden("next", &next.encode()),
        t!("Email address"),
        esc(address.unwrap_or("")),
        field(error, "send-email", None, false),
        t!("Send registration code"),
    )
}

/// Fields belonging to the account creation form: the address, as the user sent it before
/// (with the form that sent a code, or with this form when it comes back with an error), and
/// the code, which is not sent back. `sent` says that a code just went to `address`: the
/// code field is then described by the message that says so.
pub(crate) fn inputs(
    state: &AppState,
    error: Option<FormError>,
    address: Option<&str>,
    sent: bool,
) -> String {
    if !state.config.registration_policy.requires_email() {
        return String::new();
    }
    format!(
        "<label for=\"email\">{}</label>\n\
         <input type=\"email\" id=\"email\" name=\"email\" value=\"{}\" autocomplete=\"email\" \
         required{}>\n\
         <label for=\"email-code\">{}</label>\n\
         <input type=\"text\" id=\"email-code\" name=\"email_code\" autocomplete=\"one-time-code\" \
         autocapitalize=\"none\" spellcheck=\"false\" required{}>\n",
        t!("Verified email address"),
        esc(address.unwrap_or("")),
        field(error, "email", None, false),
        t!("Registration code from email"),
        field(error, "email-code", sent.then_some(SENT), false),
    )
}

/// The IDs of the fields of the registration form that an email refusal is about.
pub(crate) const FIELDS: &[&str] = &["email", "email-code"];

fn eligible_address(state: &AppState, form: &Params) -> Result<String, HostError> {
    let address = form
        .get("email")
        .and_then(normalize_address)
        .ok_or_else(|| HostError::Refused(t!("Enter a valid email address.").into()))?;
    if !state.config.registration_policy.email_allowed(&address) {
        return Err(HostError::Refused(
            t!("This server does not accept that email address.").into(),
        ));
    }
    Ok(address)
}

async fn save(
    state: &AppState,
    csrf: &Csrf,
    address: &str,
    code: &EmailCode,
) -> Result<(), StoreError> {
    let key = key(state, csrf, address);
    let digest = code.digest();
    let expires = Some(code.expires_at);
    loop {
        let saved = match state.store.0.get(KIND, &key).await? {
            Some(old) => {
                state
                    .store
                    .replace(KIND, &key, &old, &digest, expires)
                    .await?
            }
            None => state.store.insert(KIND, &key, &digest, expires).await?,
        };
        if saved {
            return Ok(());
        }
    }
}

/// POST /register/email
pub(crate) async fn send(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if !state.config.registration || !state.config.registration_policy.requires_email() {
        return pages::not_found(&state);
    }
    let Some(mail) = state.host.account_email() else {
        return unavailable(
            &state,
            "registration asks for an email address, and the homeserver has no mail",
        );
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form_back(
            &state,
            Back::register(&state, &Next::ACCOUNT, t!("Back to registration")),
        );
    };
    let next = Next::parse(form.get("next"));
    if !check_form(&state, &headers, "register_email", form.get("csrf")) {
        return bad_form_back(
            &state,
            Back::register(&state, &next, t!("Back to registration")),
        );
    }
    if let Some(r) = crate::captcha::gate(&state, &headers, &next).await {
        return r;
    }
    let refuse = async |message: &str, status: StatusCode| {
        let csrf = Csrf::of(&state, &headers);
        register_mail_refused(&state, &csrf, &next, form.get("email"), message, status).await
    };
    let address = match eligible_address(&state, &form) {
        Ok(address) => address,
        Err(HostError::Refused(reason)) => return refuse(&reason, StatusCode::BAD_REQUEST).await,
        Err(e) => return unavailable(&state, e),
    };
    if !allow_mail(&state, &peer, &address, MailPurpose::Registration) {
        return refuse(
            t!(
                "Too many registration codes were requested. Wait a few minutes before requesting \
             another."
            ),
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let code = EmailCode::new(&state, "register");
    // A solved check sends only a few codes, and lives as long as the last of them.
    if let Some(r) = crate::captcha::spend_mail(&state, &headers, &next, code.expires_at).await {
        return r;
    }
    let csrf = Csrf::of(&state, &headers);
    if let Err(e) = save(&state, &csrf, &address, &code).await {
        return unavailable(&state, e);
    }
    if let Err(e) = mail
        .enqueue_verification(&address, EmailVerification::Registration, &code)
        .await
    {
        return unavailable(&state, e);
    }
    // the next step, filled in: no address in a URL, and none to type again
    register_after_code(&state, &csrf, &next, &address).await
}

/// Consume a proof only after the other registration fields have passed validation.
/// The homeserver atomically attaches the result while creating the account.
pub(crate) async fn verified(
    state: &AppState,
    csrf: &Csrf,
    form: &Params,
) -> Result<Option<String>, HostError> {
    if !state.config.registration_policy.requires_email() {
        return Ok(None);
    }
    if state.host.account_email().is_none() {
        return Err(HostError::Unsupported);
    }
    let address = eligible_address(state, form)?;
    let invalid = || {
        HostError::Refused(
            t!("Enter the latest email code in the browser that requested it, or request a new code.")
                .into(),
        )
    };
    let code = form
        .get("email_code")
        .map(str::trim)
        .filter(|s| s.len() == 43 && crate::login::is_ref(s))
        .ok_or_else(invalid)?;
    let key = key(state, csrf, &address);
    let failed = |e: StoreError| HostError::Failed(e.to_string());
    let entry = state
        .store
        .get::<String>(KIND, &key)
        .await
        .map_err(failed)?
        .ok_or_else(invalid)?;
    if !crypto::ct_eq(entry.value.as_bytes(), crypto::secret_key(code).as_bytes()) {
        return Err(invalid());
    }
    // A concurrent resend can replace this entry between reading and consuming it.
    // Expire exactly the proof we checked; a new proof remains usable.
    let consumed = state
        .store
        .replace(KIND, &key, &entry.raw, &"", Some(state.now()))
        .await
        .map_err(failed)?;
    if !consumed {
        return Err(invalid());
    }
    Ok(Some(address))
}
