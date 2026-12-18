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
    login::{Next, bad_form_back, register_mail_refused, unavailable},
    pages::{self, Back, FormError, Page, esc, field, hidden},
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

/// The mail request is a separate form: it sends no password or registration token. After it
/// was refused, its address comes back as it was typed.
pub(crate) fn fields(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    error: Option<FormError>,
    address: Option<&str>,
) -> String {
    if !state.config.registration_policy.requires_email() {
        return String::new();
    }
    format!(
        "<h2>Verify your email address</h2>\n\
        <form method=\"post\" action=\"{}\">{}{}\n\
        <label for=\"send-email\">Email address</label>\n\
        <input type=\"email\" id=\"send-email\" name=\"email\" value=\"{}\" autocomplete=\"email\" required{}>\n\
        <div class=\"actions\"><button type=\"submit\">Send registration code</button></div></form>\n",
        esc(&state.path("register/email")),
        hidden("csrf", &csrf.token(state, "register_email")),
        hidden("next", &next.encode()),
        esc(address.unwrap_or("")),
        field(error, "send-email", None, false),
    )
}

/// Fields belonging to the account creation form: the address, as the user sent it before if
/// the form comes back with an error, and the code, which is not sent back.
pub(crate) fn inputs(state: &AppState, error: Option<FormError>, address: Option<&str>) -> String {
    if !state.config.registration_policy.requires_email() {
        return String::new();
    }
    format!(
        "<label for=\"email\">Verified email address</label>\n\
         <input type=\"email\" id=\"email\" name=\"email\" value=\"{}\" autocomplete=\"email\" \
         required{}>\n\
         <label for=\"email-code\">Registration code from email</label>\n\
         <input type=\"text\" id=\"email-code\" name=\"email_code\" autocomplete=\"one-time-code\" \
         autocapitalize=\"none\" spellcheck=\"false\" required{}>\n",
        esc(address.unwrap_or("")),
        field(error, "email", None, false),
        field(error, "email-code", None, false),
    )
}

/// The IDs of the fields of the registration form that an email refusal is about.
pub(crate) const FIELDS: &[&str] = &["email", "email-code"];

fn eligible_address(state: &AppState, form: &Params) -> Result<String, HostError> {
    let address = form
        .get("email")
        .and_then(normalize_address)
        .ok_or_else(|| HostError::Refused("Enter a valid email address.".into()))?;
    if !state.config.registration_policy.email_allowed(&address) {
        return Err(HostError::Refused(
            "This server does not accept that email address.".into(),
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
        return unavailable(&state);
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form_back(
            &state,
            Back::register(&state, &Next::ACCOUNT, "Back to registration"),
        );
    };
    let next = Next::parse(form.get("next"));
    if !check_form(&state, &headers, "register_email", form.get("csrf")) {
        return bad_form_back(
            &state,
            Back::register(&state, &next, "Back to registration"),
        );
    }
    if let Some(r) = crate::captcha::gate(&state, &headers, &next).await {
        return r;
    }
    let refuse = |message: &str, status: StatusCode| {
        let csrf = Csrf::of(&state, &headers);
        register_mail_refused(&state, &csrf, &next, form.get("email"), message, status)
    };
    let address = match eligible_address(&state, &form) {
        Ok(address) => address,
        Err(HostError::Refused(reason)) => return refuse(&reason, StatusCode::BAD_REQUEST),
        Err(_) => return unavailable(&state),
    };
    if !allow_mail(&state, &peer, &address, MailPurpose::Registration) {
        return refuse(
            "Too many registration codes were requested. Wait a few minutes before requesting \
             another.",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let code = EmailCode::new(&state, "register");
    // A solved check sends only a few codes, and lives as long as the last of them.
    if let Some(r) = crate::captcha::spend_mail(&state, &headers, &next, code.expires_at).await {
        return r;
    }
    let csrf = Csrf::of(&state, &headers);
    if save(&state, &csrf, &address, &code).await.is_err()
        || mail
            .enqueue_verification(&address, EmailVerification::Registration, &code)
            .await
            .is_err()
    {
        return unavailable(&state);
    }
    let body = format!(
        "<p>Check your inbox, then <a href=\"{}\">continue registration</a> in this browser. Use the most recent code.</p>",
        esc(&next.register_path(&state))
    );
    Page::new("Verify your email address", body).render(&state)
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
            "Enter the latest email code in the browser that requested it, or request a new code."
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
