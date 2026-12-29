//! Verified email addresses, password sign-in by email, and account recovery.

use std::{fmt, time::SystemTime};

use async_trait::async_trait;
use axum::{body::Bytes, extract::State, response::Response};
use http::{HeaderMap, StatusCode};

use crate::{
    account, crypto,
    form::Params,
    host::HostError,
    http_util::{Csrf, Peer, check_form, see_other},
    lang::t,
    login::{AccountPage, Next, bad_form_back, unavailable},
    pages::{self, Back, FormError, Page, esc, field, form_alert, hidden},
    session::{self, Current},
    state::AppState,
};

/// The letters in an email code: about 69 bits, which cannot be guessed while it lives, neither
/// in the forms nor from the digest in a database.
const EMAIL_CODE_LEN: usize = 16;

/// A message for delivery through the homeserver's mail queue. The URL opens a form.
/// The user puts the code into it: letters in groups of four, as in `WDJB-MJHT-BCDF-GHJK`, since
/// the mail may be on another device than the form. Capitals, dashes and spaces do not matter
/// there. Keep the code out of URLs, logs and database proofs.
#[derive(Clone)]
pub struct EmailCode {
    pub code: String,
    pub page: String,
    pub expires_at: SystemTime,
}

impl EmailCode {
    pub(crate) fn new(state: &AppState, page: &str) -> Self {
        Self {
            code: crypto::shown_letter_code(&crypto::letter_code(EMAIL_CODE_LEN)),
            page: state.url(page),
            expires_at: state.now() + state.config.lifetimes.email_code,
        }
    }

    /// The digest to retain for verification. A database proof cannot be presented in a form.
    pub fn digest(&self) -> String {
        crypto::secret_key(&self.code.replace('-', ""))
    }
}

impl fmt::Debug for EmailCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailCode")
            .field("code", &"<redacted>")
            .field("page", &self.page)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Tell the recipient which operation generated the verification code.
#[derive(Clone, Copy, Debug)]
pub enum EmailVerification<'a> {
    /// Add this address to the specified signed-in Matrix account.
    Account(&'a str),
    /// Verify the address before a new account is created.
    Registration,
}

/// The account database and delivery queue for email. Implement this and return it from
/// [`crate::Host::account_email`] to enable the email forms and sign-in.
///
/// Every address passed in is normalized by Lithostroton. Give a verified address at
/// most one owner across all users. Locked and deactivated users cannot use these flows.
/// Revoke outstanding proofs on password changes (including through other APIs), address
/// removal, and deactivation. Deactivation must also release the user's addresses.
#[async_trait]
pub trait AccountEmail: Send + Sync {
    /// Check the password and read the credential version in the same database snapshot.
    /// Rotate this opaque version atomically when changing a password or deactivating a user.
    /// Lithostroton also calls this with an address no account owns, and with a password
    /// that cannot match, so that sign-in by email takes as long for unknown addresses and
    /// over its rate limit: take as long as for a wrong password of a known user. A limit of
    /// the host's own must not show here either, see [`crate::Host::check_password`].
    async fn check_password_versioned(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<(crate::User, String)>, HostError>;

    /// Current credential version of an active user. None for a locked or missing user.
    async fn credential_version(&self, user_id: &str) -> Result<Option<String>, HostError>;

    /// Check the credential version and create the device/tokens in the same transaction.
    async fn create_session_versioned(
        &self,
        new: crate::NewSession,
        version: &str,
    ) -> Result<crate::Tokens, HostError>;

    /// The verified addresses of this user.
    async fn addresses(&self, user_id: &str) -> Result<Vec<String>, HostError>;

    /// The full Matrix ID of the active owner of this verified address, for sign-in.
    async fn verified_user(&self, address: &str) -> Result<Option<String>, HostError>;

    /// Queue the verification message. For an existing account, bind the code digest
    /// to the user and address with its expiry, replacing any previous proof for the
    /// same pair. For registration, the calling registration flow handles the proof.
    /// [`crate::page_language`] is the language of the page that asked for it.
    async fn enqueue_verification(
        &self,
        address: &str,
        purpose: EmailVerification<'_>,
        code: &EmailCode,
    ) -> Result<(), HostError>;

    /// Atomically consume the matching verification proof and attach an unclaimed
    /// address to the same active user. Return false for a missing, expired or used
    /// proof, or when another account already owns this address.
    async fn confirm_address(
        &self,
        user_id: &str,
        address: &str,
        digest: &str,
        now: SystemTime,
    ) -> Result<bool, HostError>;

    /// Remove only this user's address and invalidate proofs for it.
    async fn remove_address(&self, user_id: &str, address: &str) -> Result<(), HostError>;

    /// Queue a recovery request. Return the same result for unknown and known addresses
    /// and keep SMTP delivery off the request path. Only an active, verified owner may
    /// receive a code. Bind the digest to that account, address and current credentials
    /// before delivery; replace previous reset codes for that account.
    /// [`crate::page_language`] is the language of the page that asked for it.
    async fn enqueue_reset(&self, address: &str, code: &EmailCode) -> Result<(), HostError>;

    /// Atomically claim this live reset code once and return the active user's full ID.
    /// Check that the address is still verified for that account and the credentials
    /// still match the generation at issuance. A failed claim returns None.
    async fn claim_reset(&self, digest: &str, now: SystemTime)
    -> Result<Option<String>, HostError>;

    /// Atomically recheck expiry, ownership, active status, current credentials, and
    /// the claim above. Set the password, invalidate outstanding proofs, and revoke
    /// all devices and access/refresh tokens. Return false for an obsolete claim.
    async fn reset_password(
        &self,
        user_id: &str,
        digest: &str,
        new_password: &str,
        now: SystemTime,
    ) -> Result<bool, HostError>;
}

/// An SMTP dot-atom mailbox. RFC 5321 preserves local-part case; only DNS labels fold.
pub(crate) fn normalize_address(raw: &str) -> Option<String> {
    let value = raw.trim_matches(' ');
    let (local, domain) = value.split_once('@')?;
    let atom = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b);
    if value.len() > 254
        || local.len() > 64
        || local
            .split('.')
            .any(|p| p.is_empty() || !p.bytes().all(atom))
        || domain.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(format!("{local}@{}", domain.to_ascii_lowercase()))
}

/// What a mail is for. A recipient has a bucket for each, so that requests that need no
/// sign-in or CAPTCHA (recovery) cannot hold up a code for another purpose.
#[derive(Clone, Copy)]
pub(crate) enum MailPurpose {
    Account,
    Registration,
    Recovery,
}

pub(crate) fn allow_mail(
    state: &AppState,
    peer: &Peer,
    address: &str,
    purpose: MailPurpose,
) -> bool {
    let purpose = match purpose {
        MailPurpose::Account => "account",
        MailPurpose::Registration => "registration",
        MailPurpose::Recovery => "recovery",
    };
    let recipient = crypto::secret_key(&address.to_ascii_lowercase());
    state.limits.mail_ip.check(&peer.0).is_ok()
        && state
            .limits
            .mail_recipient
            .check(&format!("{purpose}:{recipient}"))
            .is_ok()
}

/// The digest ([`EmailCode::digest`]) of an email code as typed, if it can be one.
pub(crate) fn typed_digest(typed: &str) -> Option<String> {
    crypto::typed_letter_code(typed, EMAIL_CODE_LEN).map(|code| crypto::secret_key(&code))
}

fn proof_digest(form: &Params) -> Option<String> {
    typed_digest(form.get("code")?)
}

/// A refused form of a page with several forms: which form (its action, which also prefixes
/// its fields' IDs), the address typed in it, and the error. Passwords and codes are not sent
/// back.
#[derive(Clone, Copy)]
struct Refused<'a> {
    form: &'a str,
    address: Option<&'a str>,
    error: FormError<'a>,
}

impl Refused<'_> {
    /// The alert of the error, above the refused form.
    fn alert_for(refused: Option<Self>, form: &str) -> String {
        form_alert(refused.filter(|r| r.form == form).map(|r| r.error))
    }

    /// The attributes that tie the field `id` of the form `form` to the error; `first` says
    /// whether it is its form's first field, which an error about the whole form describes
    /// and focuses. `help` is the ID of the field's help text, if it has one.
    fn attrs(
        refused: Option<Self>,
        form: &str,
        id: &str,
        help: Option<&str>,
        first: bool,
    ) -> String {
        let here = refused.is_some_and(|r| r.form == form);
        field(refused.map(|r| r.error), id, help, here && first)
    }
}

/// What a page of several forms says about the form just sent: a code went to the address
/// typed in it (for recovery: if that address can recover an account), or it was refused.
/// The address travels only in this answer to the form, never in a URL.
#[derive(Clone, Copy)]
enum Answer<'a> {
    Sent(&'a str),
    Refused(Refused<'a>),
}

impl<'a> Answer<'a> {
    fn sent_to(self) -> Option<&'a str> {
        match self {
            Answer::Sent(address) => Some(address),
            Answer::Refused(_) => None,
        }
    }

    fn refused(self) -> Option<Refused<'a>> {
        match self {
            Answer::Sent(_) => None,
            Answer::Refused(refused) => Some(refused),
        }
    }

    /// The address the address field of the form `form` holds, as a `value` attribute: after a
    /// code was sent, the address it went to, so that the forms that send and use a code need
    /// it typed no more; after a form was refused, what was typed in it.
    fn value(answer: Option<Self>, form: &str) -> String {
        let address = match answer {
            Some(Answer::Sent(address)) => Some(address),
            Some(Answer::Refused(r)) if r.form == form => r.address,
            _ => None,
        };
        address
            .map(|a| format!(" value=\"{}\"", esc(a)))
            .unwrap_or_default()
    }
}

/// The ID of the message that says where a verification code went.
const VERIFY_SENT: &str = "verify-sent";

/// The email addresses page: after a code was sent, the send and verify forms hold its
/// address and the code field is focused and described by where the code went; after a
/// refused form, its error.
fn address_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    addresses: &[String],
    answer: Option<Answer>,
) -> Page {
    let refused = answer.and_then(Answer::refused);
    let sent_to = answer.and_then(Answer::sent_to);
    let path = esc(&state.path("account/email"));
    let token = hidden("csrf", &csrf.token(state, "account_email"));
    let alert = |form: &str| Refused::alert_for(refused, form);
    let attrs = |form: &str, name: &str, first: bool| {
        Refused::attrs(refused, form, &format!("{form}-{name}"), None, first)
    };
    // the fields of each form have IDs of their own: `<form>-current`, `<form>-address`
    let password = |form: &str| {
        format!(
            "<label for=\"{form}-current\">{}</label>\n\
             <input type=\"password\" id=\"{form}-current\" name=\"current\" \
             autocomplete=\"current-password\" required{}>\n",
            t!("Current password"),
            attrs(form, "current", false)
        )
    };
    let address = |form: &str| {
        format!(
            "<label for=\"{form}-address\">{}</label>\n\
             <input type=\"email\" id=\"{form}-address\" name=\"address\"{} autocomplete=\"email\" \
             required{}>\n",
            t!("Email address"),
            Answer::value(answer, form),
            attrs(form, "address", true)
        )
    };
    let sent = sent_to
        .map(|a| {
            format!(
                "<p role=\"status\" id=\"{VERIFY_SENT}\">{}</p>\n",
                t!(
                    "Check the inbox of <strong>{address}</strong> for a verification code, and \
                     enter it below.",
                    address = esc(a)
                )
            )
        })
        .unwrap_or_default();
    let remove = if addresses.is_empty() {
        // a refused removal of the last address, removed meanwhile, still shows its error
        format!(
            "{}<p>{}</p>",
            alert("remove"),
            t!("You have no verified email addresses.")
        )
    } else {
        let chosen = refused
            .filter(|r| r.form == "remove")
            .and_then(|r| r.address);
        let options: String = addresses
            .iter()
            .map(|a| {
                let selected = if chosen == Some(a.as_str()) {
                    " selected"
                } else {
                    ""
                };
                format!("<option{selected}>{}</option>", esc(a))
            })
            .collect();
        format!(
            "{}<form method=\"post\" action=\"{path}\">{token}{}\n\
            <label for=\"remove-address\">{}</label>\n\
            <select id=\"remove-address\" name=\"address\" required{}>{options}</select>\n\
            {}<div class=\"actions\"><button type=\"submit\">{}</button></div></form>",
            alert("remove"),
            hidden("action", "remove"),
            t!("Verified email addresses"),
            attrs("remove", "address", true),
            password("remove"),
            t!("Remove selected address"),
        )
    };
    let body = format!(
        "<h2>{yours}</h2>\n{remove}\n\
         <h2>{add}</h2><p>{add_help}</p>\n\
         {send_alert}<form method=\"post\" action=\"{path}\">{token}{send}{send_address}{send_password}\
         <div class=\"actions\"><button type=\"submit\">{send_button}</button></div></form>\n\
         <h2>{verify_heading}</h2>{verify_alert}{sent}<form method=\"post\" action=\"{path}\">{token}{verify}{verify_address}\
         <label for=\"verify-code\">{code_label}</label>\n\
         <input type=\"text\" id=\"verify-code\" name=\"code\" autocomplete=\"one-time-code\" \
         autocapitalize=\"characters\" spellcheck=\"false\" required{code_attrs}>\n\
         {verify_password}<div class=\"actions\"><button type=\"submit\">{verify_button}</button></div></form>",
        yours = t!("Your addresses"),
        add = t!("Add an address"),
        add_help = t!("A verified address lets you sign in and recover your account."),
        send_button = t!("Send verification code"),
        verify_heading = t!("Verify an address"),
        code_label = t!("Verification code"),
        verify_button = t!("Verify email address"),
        send_alert = alert("send"),
        send = hidden("action", "send"),
        send_address = address("send"),
        send_password = password("send"),
        verify_alert = alert("verify"),
        verify = hidden("action", "verify"),
        verify_address = address("verify"),
        code_attrs = match sent_to {
            Some(_) => field(None, "verify-code", Some(VERIFY_SENT), true),
            None => attrs("verify", "code", false),
        },
        verify_password = password("verify"),
    );
    account::page(state, csrf, current, t!("Email addresses"), body)
}

/// GET /account/email
pub(crate) async fn address_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(mail) = state.host.account_email() else {
        return pages::not_found(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Email).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let addresses = match mail.addresses(&current.user.user_id).await {
        Ok(a) => a,
        Err(e) => return unavailable(&state, e),
    };
    let csrf = Csrf::of(&state, &headers);
    address_page(&state, &csrf, &current, &addresses, None).render(&state)
}

/// The email addresses page again, after a form: the next step after a code was sent, or the
/// refused form.
async fn address_answered(
    state: &AppState,
    mail: &dyn AccountEmail,
    headers: &HeaderMap,
    current: &Current,
    answer: Answer<'_>,
    status: StatusCode,
) -> Response {
    let addresses = match mail.addresses(&current.user.user_id).await {
        Ok(a) => a,
        Err(e) => return unavailable(state, e),
    };
    let csrf = Csrf::of(state, headers);
    address_page(state, &csrf, current, &addresses, Some(answer))
        .status(status)
        .render(state)
}

/// POST /account/email
pub(crate) async fn address_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(mail) = state.host.account_email() else {
        return pages::not_found(&state);
    };
    let current = match account::signed_in(&state, &headers, AccountPage::Email).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let back = || {
        Back::to(
            &state,
            &Next::Account(AccountPage::Email),
            t!("Back to Email addresses"),
        )
    };
    let Ok(form) = Params::parse(&body) else {
        return bad_form_back(&state, back());
    };
    if !check_form(&state, &headers, "account_email", form.get("csrf")) {
        return bad_form_back(&state, back());
    }
    let Some(action) = form
        .get("action")
        .filter(|a| matches!(*a, "remove" | "send" | "verify"))
    else {
        return bad_form_back(&state, back());
    };
    // the refused form comes back with its error, tied to the fields it is about
    let (address_field, current_field) = (format!("{action}-address"), format!("{action}-current"));
    let refuse = async |fields: &[&str], message: &str, status: StatusCode| {
        let error = if fields.is_empty() {
            FormError::form(message)
        } else {
            FormError::about(fields, message)
        };
        let refused = Refused {
            form: action,
            address: form.get("address"),
            error,
        };
        address_answered(
            &state,
            mail,
            &headers,
            &current,
            Answer::Refused(refused),
            status,
        )
        .await
    };
    let Some(address) = form.get("address").and_then(normalize_address) else {
        return refuse(
            &[&address_field],
            t!("Enter a valid email address."),
            StatusCode::BAD_REQUEST,
        )
        .await;
    };
    let user_id = &current.user.user_id;
    if matches!(action, "send" | "verify")
        && !state.config.registration_policy.email_allowed(&address)
    {
        return refuse(
            &[&address_field],
            t!("This server does not accept that email address."),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    match account::confirm_password(&state, &peer, user_id, form.get("current")).await {
        Ok(()) => {}
        Err(Ok(message)) => {
            return refuse(&[&current_field], message, StatusCode::BAD_REQUEST).await;
        }
        Err(Err(e)) => return unavailable(&state, e),
    }
    match action {
        "send" => {
            if !allow_mail(&state, &peer, &address, MailPurpose::Account) {
                return refuse(
                    &[],
                    t!("Too many codes were requested. Wait a few minutes before requesting another."),
                    StatusCode::TOO_MANY_REQUESTS,
                )
                .await;
            }
            let code = EmailCode::new(&state, "account/email");
            if let Err(e) = mail
                .enqueue_verification(&address, EmailVerification::Account(user_id), &code)
                .await
            {
                return unavailable(&state, e);
            }
            // the next step, filled in: no address in a URL, and none to type again
            let sent = Answer::Sent(&address);
            address_answered(&state, mail, &headers, &current, sent, StatusCode::OK).await
        }
        "verify" => {
            let Some(digest) = proof_digest(&form) else {
                return refuse(
                    &["verify-code"],
                    t!("The verification code is invalid or has expired."),
                    StatusCode::BAD_REQUEST,
                )
                .await;
            };
            match mail
                .confirm_address(user_id, &address, &digest, state.now())
                .await
            {
                Ok(true) => see_other(&state.path("account/email")),
                Ok(false) => {
                    refuse(
                        &["verify-code", "verify-address"],
                        t!(
                            "The address could not be verified. Check the address and the code, or \
                         request a new code."
                        ),
                        StatusCode::BAD_REQUEST,
                    )
                    .await
                }
                Err(e) => unavailable(&state, e),
            }
        }
        _ => match mail.remove_address(user_id, &address).await {
            Ok(()) => see_other(&state.path("account/email")),
            Err(e) => unavailable(&state, e),
        },
    }
}

/// The ID of the message that says where a recovery code may have gone.
const RECOVER_SENT: &str = "recover-sent";

/// The recovery forms (`request` and `reset`). After a request, the page says where a code
/// may have gone, in the same words whether or not the address belongs to an account; the
/// request form holds the address, to send another code or change it; and the code field,
/// which is all the code step needs besides the new password, is focused and described by
/// that. A refused form has its error above it, tied to the fields it is about.
fn recovery_page(state: &AppState, headers: &HeaderMap, answer: Option<Answer>) -> Page {
    let csrf = Csrf::of(state, headers);
    let refused = answer.and_then(Answer::refused);
    let requested = answer.and_then(Answer::sent_to);
    let attrs = |form: &str, id: &str, help: Option<&str>, first: bool| {
        Refused::attrs(refused, form, id, help, first)
    };
    let policy = &state.config.registration_policy;
    let (new_hint, new_help) = policy.password_help("recover-new-help");
    let message = match requested {
        Some(address) => format!(
            "<p role=\"status\" id=\"{RECOVER_SENT}\">{}</p>",
            t!(
                "If <strong>{address}</strong> can recover an account, check its inbox for a \
                 recovery code.",
                address = esc(address)
            )
        ),
        None => format!(
            "<p>{}</p>",
            t!("Enter an email address you verified on your account.")
        ),
    };
    let body = format!(
        "{message}{request_alert}<form method=\"post\" action=\"{path}\">{token}{request}\n\
         <label for=\"recover-address\">{address_label}</label>\n\
         <input type=\"email\" id=\"recover-address\" name=\"address\"{typed} autocomplete=\"email\" required{address_attrs}>\n\
         <div class=\"actions\"><button type=\"submit\">{send}</button></div></form>\n\
         <h2>{use_code}</h2>{reset_alert}<form method=\"post\" action=\"{path}\">{token}{reset}\n\
         <label for=\"recover-code\">{code_label}</label>\n\
         <input type=\"text\" id=\"recover-code\" name=\"code\" autocomplete=\"one-time-code\" \
         autocapitalize=\"characters\" spellcheck=\"false\" required{code_attrs}>\n\
         <label for=\"recover-new\">{new_label}</label>\n\
         <input type=\"password\" id=\"recover-new\" name=\"new\" autocomplete=\"new-password\" required{new_attrs}>\n{new_hint}\
         <label for=\"recover-new2\">{new2_label}</label>\n\
         <input type=\"password\" id=\"recover-new2\" name=\"new2\" autocomplete=\"new-password\" required{new2_attrs}>\n\
         <p>{consequence}</p>\n\
         <div class=\"actions\"><button type=\"submit\">{reset_button}</button></div></form>",
        address_label = t!("Verified email address"),
        send = t!("Send recovery code"),
        use_code = t!("Use a recovery code"),
        code_label = t!("Recovery code"),
        new_label = t!("New password"),
        new2_label = t!("New password again"),
        consequence = t!(
            "Resetting your password signs out your browsers and devices. A device without a key \
             backup can lose access to older encrypted messages."
        ),
        reset_button = t!("Reset password and sign out devices"),
        request_alert = Refused::alert_for(refused, "request"),
        typed = Answer::value(answer, "request"),
        address_attrs = attrs("request", "recover-address", None, true),
        reset_alert = Refused::alert_for(refused, "reset"),
        code_attrs = match requested {
            Some(_) => field(None, "recover-code", Some(RECOVER_SENT), true),
            None => attrs("reset", "recover-code", None, true),
        },
        new_attrs = attrs("reset", "recover-new", new_help, false),
        new2_attrs = attrs("reset", "recover-new2", None, false),
        path = esc(&state.path("recover")),
        token = hidden("csrf", &csrf.token(state, "recover")),
        request = hidden("action", "request"),
        reset = hidden("action", "reset"),
    );
    Page::new(t!("Recover your account"), body).cookie(csrf.set)
}

/// GET /recover. Mail links point here with no secret in the URL.
pub(crate) async fn recover_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if state.host.account_email().is_none() {
        return pages::not_found(&state);
    }
    recovery_page(&state, &headers, None).render(&state)
}

/// POST /recover
pub(crate) async fn recover_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(mail) = state.host.account_email() else {
        return pages::not_found(&state);
    };
    let back = || Back::path(&state, "recover", t!("Back to account recovery"));
    let Ok(form) = Params::parse(&body) else {
        return bad_form_back(&state, back());
    };
    if !check_form(&state, &headers, "recover", form.get("csrf")) {
        return bad_form_back(&state, back());
    }
    // The refused form comes back with its error, tied to the fields it is about. Only what
    // is wrong with the form itself is said: never whether an address or code has an account.
    let refuse = |which: &str, fields: &[&str], message: &str, status: StatusCode| {
        let refused = Refused {
            form: which,
            address: form.get("address").filter(|_| which == "request"),
            error: if fields.is_empty() {
                FormError::form(message)
            } else {
                FormError::about(fields, message)
            },
        };
        recovery_page(&state, &headers, Some(Answer::Refused(refused)))
            .status(status)
            .render(&state)
    };
    const NEW: &[&str] = &["recover-new", "recover-new2"];
    match form.get("action") {
        Some("request") => {
            let Some(address) = form.get("address").and_then(normalize_address) else {
                return refuse(
                    "request",
                    &["recover-address"],
                    t!("Enter a valid email address."),
                    StatusCode::BAD_REQUEST,
                );
            };
            if allow_mail(&state, &peer, &address, MailPurpose::Recovery)
                && let Err(e) = mail
                    .enqueue_reset(&address, &EmailCode::new(&state, "recover"))
                    .await
            {
                tracing::warn!(error = %e, "the homeserver failed to enqueue an email recovery request");
            }
            // the address as the user typed it (normalized), whether or not an account has it
            recovery_page(&state, &headers, Some(Answer::Sent(&address))).render(&state)
        }
        Some("reset") => {
            let refuse = |fields: &[&str], message: &str, status: StatusCode| {
                refuse("reset", fields, message, status)
            };
            if state.limits.password_address.check(&peer.0).is_err() {
                return refuse(
                    &[],
                    t!("Too many attempts. Wait a minute and try again."),
                    StatusCode::TOO_MANY_REQUESTS,
                );
            }
            let Some(new) = form.get("new").filter(|p| !p.is_empty()) else {
                return refuse(NEW, t!("Choose a new password."), StatusCode::BAD_REQUEST);
            };
            if Some(new) != form.get("new2") {
                return refuse(
                    NEW,
                    t!("The new passwords are not the same."),
                    StatusCode::BAD_REQUEST,
                );
            }
            if let Some(reason) = state.config.registration_policy.password_error(new) {
                return refuse(NEW, &reason, StatusCode::BAD_REQUEST);
            }
            let invalid = || {
                refuse(
                    &["recover-code"],
                    t!("The recovery code is invalid or has expired. Request a new code."),
                    StatusCode::BAD_REQUEST,
                )
            };
            let Some(digest) = proof_digest(&form) else {
                return invalid();
            };
            let user_id = match mail.claim_reset(&digest, state.now()).await {
                Ok(Some(id)) => id,
                Ok(None) => return invalid(),
                Err(e) => return unavailable(&state, e),
            };
            // Failure to reach the browser store must not leave active browser sessions
            // after a password reset. The host checks the claim again in its transaction.
            if let Err(e) = session::invalidate_all(&state, &user_id).await {
                return unavailable(&state, e);
            }
            match mail
                .reset_password(&user_id, &digest, new, state.now())
                .await
            {
                Ok(true) => {
                    let body = format!(
                        "<p>{}</p>{}",
                        t!(
                            "Your password has changed. <a href=\"{link}\">Sign in</a> using \
                             your new password.",
                            link = esc(&state.path("login"))
                        ),
                        linked_identities(&state, &user_id).await
                    );
                    Page::new(t!("Password reset"), body).render(&state)
                }
                Ok(false) => invalid(),
                Err(HostError::Refused(reason)) => refuse(
                    NEW,
                    &t!("{reason} Request a new code to try again.", reason = reason),
                    StatusCode::BAD_REQUEST,
                ),
                Err(e) => unavailable(&state, e),
            }
        }
        _ => bad_form_back(&state, back()),
    }
}

/// After a recovery, the external accounts that can still sign in without the password: one
/// added by someone who had the old password survives the reset.
async fn linked_identities(state: &AppState, user_id: &str) -> String {
    let Some(host) = state.host.external_identities() else {
        return String::new();
    };
    let list = match host.linked(user_id).await {
        Ok(links) if links.is_empty() => return String::new(),
        Ok(links) => links
            .iter()
            .map(|(issuer, subject)| {
                let label = state
                    .config
                    .oidc_providers
                    .iter()
                    .find(|p| &p.issuer == issuer)
                    .map_or(issuer.as_str(), |p| p.label.as_str());
                format!("<li>{} &middot; {}</li>", esc(label), esc(subject))
            })
            .collect::<String>(),
        Err(e) => {
            tracing::warn!(error = %e, "the homeserver failed to list linked identities");
            String::new()
        }
    };
    let list = if list.is_empty() {
        format!(
            "<p>{}</p>",
            t!("Check which external accounts can sign in to your account.")
        )
    } else {
        format!(
            "<p>{}</p><ul>{list}</ul>",
            t!("These external accounts can still sign in to your account without the password:")
        )
    };
    let manage = if state.config.account_management {
        format!(
            "<p>{}</p>",
            t!(
                "If you do not recognise one, <a href=\"{link}\">sign in and disconnect it</a>.",
                link = esc(&Next::Account(AccountPage::Identities).login_path(state))
            )
        )
    } else {
        String::new()
    };
    format!("<h2>{}</h2>{list}{manage}", t!("External sign-in"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_mailboxes_and_reject_header_characters() {
        assert_eq!(
            normalize_address(" Alice+app@EXAMPLE.org ").as_deref(),
            Some("Alice+app@example.org")
        );
        for bad in [
            "a..b@example.org",
            ".a@example.org",
            "a@bad-.org",
            "a@x..org",
            "a@b@c",
            "a@b\r\nBcc: other@example.org",
            "a @b.org",
            "a@",
        ] {
            assert!(normalize_address(bad).is_none());
        }
    }
}
