//! Signing in and out in the browser, and creating an account (`prompt=create`).
//!
//! Where the browser goes after signing in is never a URL from the request: it is a
//! [`Next`], a reference to a sign-in request, a device code or the account page, which
//! Lithostroton turns into a path of its own. So the pages cannot be made to redirect
//! anywhere else.

use axum::{
    body::Bytes,
    extract::{Query, State},
    response::Response,
};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

use crate::{
    error::Logged,
    form::Params,
    host::{Availability, HostError, NewUser},
    http_util::{Csrf, Peer, check_form, see_other},
    lang::t,
    pages::{self, Back, FormError, Page, alert, esc, field, form_alert, hidden},
    registration_email::SendEmail,
    session,
    state::AppState,
};

/// Where to go after signing in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    /// The consent page of an authorization request.
    Authorize(String),
    /// The consent page of a device grant, by its user code.
    Link(String),
    /// A page of the account.
    Account(AccountPage),
}

/// The pages of the account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum AccountPage {
    Overview,
    Profile,
    Sessions,
    /// One session, by device ID.
    Session(String),
    /// The confirmation of signing a session out.
    SignOut(String),
    Password,
    Email,
    Identities,
    CrossSigning,
    Deactivate,
}

pub(crate) fn is_ref(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn enc(s: &str) -> String {
    form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

/// Whether `id` can name an existing session on the account pages: the homeserver's device IDs
/// from legacy logins may hold any characters, so only the length is checked. They are encoded
/// wherever they go.
pub(crate) fn is_device_ref(id: &str) -> bool {
    !id.is_empty() && id.len() <= 255
}

/// `s` as a query value, percent-encoded but for unreserved characters and `:`, which keep
/// the `next` values readable.
fn query_value(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b':') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

impl Next {
    pub const ACCOUNT: Next = Next::Account(AccountPage::Overview);

    pub(crate) fn authorization_request(&self) -> Option<&str> {
        if let Self::Authorize(id) = self {
            Some(id)
        } else {
            None
        }
    }

    pub fn parse(s: Option<&str>) -> Next {
        let Some(s) = s else {
            return Next::ACCOUNT;
        };
        let (kind, rest) = s.split_once(':').unwrap_or((s, ""));
        let device = |id: &str, page: fn(String) -> AccountPage| {
            if is_device_ref(id) {
                Next::Account(page(id.to_owned()))
            } else {
                Next::Account(AccountPage::Sessions)
            }
        };
        match (kind, rest) {
            ("authorize", id) if is_ref(id) => Next::Authorize(id.to_owned()),
            ("link", code) if is_ref(code) => Next::Link(code.to_owned()),
            ("account", "profile") => Next::Account(AccountPage::Profile),
            ("account", "sessions") => Next::Account(AccountPage::Sessions),
            ("account", "password") => Next::Account(AccountPage::Password),
            ("account", "email") => Next::Account(AccountPage::Email),
            ("account", "identities") => Next::Account(AccountPage::Identities),
            ("account", "cross-signing") => Next::Account(AccountPage::CrossSigning),
            ("account", "deactivate") => Next::Account(AccountPage::Deactivate),
            ("account", r) => match r.split_once(':') {
                Some(("session", id)) => device(id, AccountPage::Session),
                Some(("sign-out", id)) => device(id, AccountPage::SignOut),
                _ => Next::ACCOUNT,
            },
            _ => Next::ACCOUNT,
        }
    }

    pub fn encode(&self) -> String {
        match self {
            Next::Authorize(id) => format!("authorize:{id}"),
            Next::Link(code) => format!("link:{code}"),
            Next::Account(page) => match page {
                AccountPage::Overview => "account".to_owned(),
                AccountPage::Profile => "account:profile".to_owned(),
                AccountPage::Sessions => "account:sessions".to_owned(),
                AccountPage::Session(id) => format!("account:session:{id}"),
                AccountPage::SignOut(id) => format!("account:sign-out:{id}"),
                AccountPage::Password => "account:password".to_owned(),
                AccountPage::Email => "account:email".to_owned(),
                AccountPage::Identities => "account:identities".to_owned(),
                AccountPage::CrossSigning => "account:cross-signing".to_owned(),
                AccountPage::Deactivate => "account:deactivate".to_owned(),
            },
        }
    }

    /// The path to go to.
    pub fn path(&self, state: &AppState) -> String {
        state.path(&match self {
            Next::Authorize(id) => format!("consent?req={id}"),
            Next::Link(code) => format!("link?code={code}"),
            Next::Account(page) => match page {
                AccountPage::Overview => "account/".to_owned(),
                AccountPage::Profile => "account/profile".to_owned(),
                AccountPage::Sessions => "account/sessions".to_owned(),
                AccountPage::Session(id) => format!("account/session?device_id={}", enc(id)),
                AccountPage::SignOut(id) => format!("account/sign-out?device_id={}", enc(id)),
                AccountPage::Password => "account/password".to_owned(),
                AccountPage::Email => "account/email".to_owned(),
                AccountPage::Identities => "account/identities".to_owned(),
                AccountPage::CrossSigning => "account/cross-signing".to_owned(),
                AccountPage::Deactivate => "account/deactivate".to_owned(),
            },
        })
    }

    /// The path of the sign-in page that comes back here.
    pub fn login_path(&self, state: &AppState) -> String {
        state.path(&format!("login?next={}", query_value(&self.encode())))
    }

    /// The path of the registration page that comes back here.
    pub fn register_path(&self, state: &AppState) -> String {
        state.path(&format!("register?next={}", query_value(&self.encode())))
    }
}

#[derive(Deserialize)]
pub(crate) struct NextQuery {
    next: Option<String>,
    username: Option<String>,
}

/// The fields of the sign-in form that an error about the username or password is about.
const CREDENTIALS: &[&str] = &["username", "password"];

/// The key of a username for the per-user rate limit: the localpart, lowercased.
pub(crate) fn username_key(username: &str) -> String {
    let u = username.trim().trim_start_matches('@');
    let local = u.split(':').next().unwrap_or(u);
    local.to_lowercase()
}

async fn login_page(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    username: Option<&str>,
    error: Option<FormError<'_>>,
) -> Page {
    let (username_label, recovery) = if state.host.account_email().is_some() {
        (
            t!("Username or verified email address"),
            format!(
                "<p><a href=\"{}\">{}</a></p>\n",
                esc(&state.path("recover")),
                t!("Forgot your password?")
            ),
        )
    } else {
        (t!("Username"), String::new())
    };
    let register = if state.config.registration {
        format!(
            "<p>{}</p>\n",
            t!(
                "No account yet? <a href=\"{link}\">Create one</a>.",
                link = esc(&next.register_path(state))
            )
        )
    } else {
        String::new()
    };
    // People come here from an app that looks different: whose page this is and where it leads.
    let whose = match crate::authorize::app_of(state, next).await {
        Some(app) => format!(
            "<p>{}</p>\n",
            t!(
                "This is a page of {server}, the server that your account is on. When you are \
                 done, you go back to {app}.",
                server = esc(&state.config.server_name),
                app = app
            )
        ),
        None => String::new(),
    };
    let body = format!(
        "{alert}{whose}<form method=\"post\" action=\"{action}\">\n{csrf}{next}\
         <label for=\"username\">{username_label}</label>\n\
         <input type=\"text\" id=\"username\" name=\"username\" value=\"{username}\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" required{username_attrs}>\n\
         <label for=\"password\">{password_label}</label>\n\
         <input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" \
         required{password_attrs}>\n\
         <div class=\"actions\"><button type=\"submit\">{sign_in}</button></div>\n</form>\n\
         <p class=\"note\">{username_note}</p>\n{recovery}{register}{external}",
        external = crate::oidc::provider_forms(state, csrf, next, false, None),
        password_label = t!("Password"),
        sign_in = t!("Sign in"),
        username_note = t!(
            "Your username is the part of your Matrix ID between @ and :{server}.",
            server = esc(&state.config.server_name)
        ),
        alert = form_alert(error),
        username_attrs = field(error, "username", None, true),
        password_attrs = field(error, "password", None, false),
        action = esc(&state.path("login")),
        csrf = hidden("csrf", &csrf.token(state, "login")),
        next = hidden("next", &next.encode()),
        username = esc(username.unwrap_or("")),
    );
    let title = t!("Sign in to {server}", server = state.config.server_name);
    let mut page = Page::new(title, body).cookie(csrf.set.clone());
    page.forms_redirect_out = crate::oidc::enabled(state);
    page
}

/// `GET /login`
pub(crate) async fn login_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    let csrf = Csrf::of(&state, &headers);
    let next = Next::parse(q.next.as_deref());
    login_page(&state, &csrf, &next, q.username.as_deref(), None)
        .await
        .render(&state)
}

/// `POST /login`
pub(crate) async fn login_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    let next = Next::parse(form.get("next"));
    let csrf = Csrf::of(&state, &headers);
    if !check_form(&state, &headers, "login", form.get("csrf")) {
        return login_page(
            &state,
            &csrf,
            &next,
            form.get("username"),
            Some(FormError::form(t!(
                "The form had expired. Please try again."
            ))),
        )
        .await
        .status(StatusCode::BAD_REQUEST)
        .render(&state);
    }
    let (Some(username), Some(password)) = (form.get("username"), form.get("password")) else {
        return login_page(
            &state,
            &csrf,
            &next,
            form.get("username"),
            Some(FormError::about(
                CREDENTIALS,
                t!("Enter your username and password."),
            )),
        )
        .await
        .status(StatusCode::BAD_REQUEST)
        .render(&state);
    };
    let limited = async || {
        tracing::warn!("sign-in attempts over the rate limit");
        login_page(
            &state,
            &csrf,
            &next,
            Some(username),
            Some(FormError::form(t!(
                "Too many attempts. Wait a minute and try again."
            ))),
        )
        .await
        .status(StatusCode::TOO_MANY_REQUESTS)
        .render(&state)
    };
    if state.limits.password_address.check(&peer.0).is_err() {
        return limited().await;
    }
    let address = crate::email::normalize_address(username);
    let by_email = state.host.account_email().zip(address.as_deref());
    let verified_id = if let Some((mail, address)) = by_email {
        match mail.verified_user(address).await {
            Ok(id) => id,
            Err(e) => return unavailable(&state, e),
        }
    } else {
        None
    };
    // An unknown mailbox still gets an ordinary password check, whose result is discarded.
    let identifier = verified_id.as_deref().unwrap_or(username);
    // All verified addresses of an account share one password-guess limit, apart from the
    // username's: if either answer showed the other's limit, it would tell which account
    // owns an address. Over it an address is answered as a wrong password, after the check an
    // unknown address gets, which takes as long as a real one. The account itself is left out:
    // a host may count its wrong passwords too, and block it, or answer differently.
    let email_key = match (by_email, &verified_id) {
        (Some(_), Some(owner)) => Some(format!("email:{}", username_key(owner))),
        (Some((_, address)), None) => Some(format!("email:{}", address.to_ascii_lowercase())),
        (None, _) => None,
    };
    let limit = &state.limits.password_user;
    let over_limit = match email_key {
        Some(key) => limit.check(&key).is_err(),
        None if limit.check(&username_key(identifier)).is_err() => return limited().await,
        None => false,
    };
    let unmatchable;
    let (identifier, password) = if over_limit {
        unmatchable = crate::crypto::random_secret();
        (username, unmatchable.as_str())
    } else {
        (identifier, password)
    };
    // The generation of the account's browser sessions is read before its password is
    // checked: a password change that revokes them while this sign-in is checked revokes this
    // session too.
    let expected = verified_id
        .clone()
        .unwrap_or_else(|| session::probable_user_id(&state, identifier));
    let mut generation = match session::generation(&state, &expected).await {
        Ok(g) => g,
        Err(e) => return unavailable(&state, e),
    };
    let check = async || match state.host.account_email() {
        Some(mail) => mail
            .check_password_versioned(identifier, password)
            .await
            .map(|pair| pair.map(|(user, version)| (user, Some(version)))),
        None => state
            .host
            .check_password(identifier, password)
            .await
            .map(|user| user.map(|user| (user, None))),
    };
    let mut checked = check().await;
    if let Ok(Some((user, _))) = &checked
        && user.user_id != expected
    {
        // the host knows the name as another user ID: check again after reading its generation
        let user_id = user.user_id.clone();
        generation = match session::generation(&state, &user_id).await {
            Ok(g) => g,
            Err(e) => return unavailable(&state, e),
        };
        checked = check()
            .await
            .map(|c| c.filter(|(user, _)| user.user_id == user_id));
    }
    let (user, version) = match checked {
        Ok(Some((user, version)))
            if !over_limit
                && (by_email.is_none() || verified_id.as_deref() == Some(&user.user_id)) =>
        {
            (user, version)
        }
        Ok(_) => {
            tracing::info!("sign-in with a wrong username or password");
            // Also of a name: a host that counts wrong passwords itself may refuse the right one
            // for a while, and answers it as a wrong one.
            let message = t!(
                "Wrong username or password. After several failed attempts, wait a minute before trying again."
            );
            let error = FormError::about(CREDENTIALS, message);
            return login_page(&state, &csrf, &next, Some(username), Some(error))
                .await
                .status(StatusCode::BAD_REQUEST)
                .render(&state);
        }
        Err(e) => return unavailable(&state, e),
    };
    match session::start_versioned(
        &state,
        &user.user_id,
        generation,
        version,
        next.authorization_request(),
    )
    .await
    {
        Ok(cookie) => {
            tracing::info!(user_id = %user.user_id, "signed in");
            let mut resp = see_other(&next.path(&state));
            resp.headers_mut().append(http::header::SET_COOKIE, cookie);
            resp
        }
        Err(e) => unavailable(&state, e),
    }
}

/// `POST /logout`
pub(crate) async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Ok(form) = Params::parse(&body) else {
        return bad_form(&state);
    };
    let next = Next::parse(form.get("next"));
    if !check_form(&state, &headers, "logout", form.get("csrf")) {
        return bad_form_back(
            &state,
            Back::to(&state, &next, t!("Back to the page you were on")),
        );
    }
    match session::end(&state, &headers).await {
        Ok(cookie) => {
            let mut resp = see_other(&next.login_path(&state));
            resp.headers_mut().append(http::header::SET_COOKIE, cookie);
            resp
        }
        Err(e) => unavailable(&state, e),
    }
}

/// What the user typed in the registration form, to fill it in again after an error, and in
/// the separate form that sends the email code, to fill in the next step after a code was sent
/// or that form again after it was refused. The passwords and codes are not sent back.
#[derive(Clone, Copy, Default)]
struct Typed<'a> {
    username: Option<&'a str>,
    /// The address of the account form.
    email: Option<&'a str>,
    /// The form that sends the email code.
    send_email: SendEmail<'a>,
}

/// What the browser lets through as a new username, so that a name that cannot be one is
/// refused before the form is sent and the passwords stay: Matrix's grammar for new user IDs,
/// with what [`new_localpart`] takes off around it. The host has the last word.
const USERNAME_PATTERN: &str = r"\s*@?[A-Za-z0-9._=\-\/+]+(:.*)?\s*";

/// The localpart of a new account from what was typed: also of a whole Matrix ID, and in
/// lowercase, as Matrix has no capitals in it.
fn new_localpart(username: &str) -> String {
    let u = username.trim().trim_start_matches('@');
    u.split(':').next().unwrap_or(u).to_ascii_lowercase()
}

async fn register_page(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    typed: Typed<'_>,
    error: Option<FormError<'_>>,
) -> Page {
    let policy = &state.config.registration_policy;
    let (password_hint, password_help) = if policy.minimum_password_length > 0 {
        (
            format!(
                "<p class=\"note\" id=\"password-help\">{}</p>\n",
                t!(
                    "Use at least {n} characters.",
                    n = policy.minimum_password_length.to_string()
                )
            ),
            Some("password-help"),
        )
    } else {
        (String::new(), None)
    };
    let mail_form = crate::registration_email::fields(state, csrf, next, error, typed.send_email);
    // after a code was sent, the account form holds its address too
    let sent_to = typed.send_email.sent_to();
    // below the form that sends the email code, a heading of its own ends that form's section
    let heading = if mail_form.is_empty() {
        String::new()
    } else {
        format!("<h2>{}</h2>\n", t!("Create your account"))
    };
    let whose = match crate::authorize::app_of(state, next).await {
        Some(app) => format!(
            "<p>{}</p>\n",
            t!(
                "This is a page of {server}, the server that your account will be on. When you \
                 are done, you go back to {app}.",
                server = esc(&state.config.server_name),
                app = app
            )
        ),
        None => String::new(),
    };
    let body = format!(
        "{alert}{whose}{mail_form}{heading}<form method=\"post\" action=\"{action}\">\n{csrf}{next}\
         <label for=\"username\">{username_label}</label>\n\
         <input type=\"text\" id=\"username\" name=\"username\" value=\"{username}\" \
         autocomplete=\"username\" autocapitalize=\"none\" spellcheck=\"false\" \
         pattern=\"{username_pattern}\" title=\"{username_rule}\" required{username_attrs}>\n\
         <p class=\"note\" id=\"username-rule\">{username_rule}</p>\n\
         <p class=\"note\" id=\"username-help\">{username_help}</p>\n{mail_inputs}\
         <label for=\"password\">{password_label}</label>\n\
         <input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"new-password\" \
         required{password_attrs}>\n{password_hint}\
         <label for=\"password2\">{password2_label}</label>\n\
         <input type=\"password\" id=\"password2\" name=\"password2\" autocomplete=\"new-password\" \
         required{password2_attrs}>\n\
         {policy_fields}<div class=\"actions\"><button type=\"submit\">{create}</button></div>\n</form>\n\
         <p>{have_account}</p>\n",
        username_label = t!("Username"),
        username_pattern = esc(USERNAME_PATTERN),
        username_rule = esc(t!(
            "Use only the letters a to z, digits and . _ = - / +, without spaces. For example: anna.smith"
        )),
        username_help = t!(
            "Your Matrix ID will be @username:{server}. It is the address by which others find you.",
            server = esc(&state.config.server_name)
        ),
        password_label = t!("Password"),
        password2_label = t!("Password again"),
        create = t!("Create account"),
        have_account = t!(
            "Have an account? <a href=\"{link}\">Sign in</a>.",
            link = esc(&next.login_path(state))
        ),
        alert = form_alert(error),
        username_attrs = field(error, "username", Some("username-rule username-help"), true),
        password_attrs = field(error, "password", password_help, false),
        password2_attrs = field(error, "password2", None, false),
        action = esc(&state.path("register")),
        mail_inputs = crate::registration_email::inputs(
            state,
            error,
            sent_to.or(typed.email),
            sent_to.is_some()
        ),
        policy_fields = policy.fields(error),
        csrf = hidden("csrf", &csrf.token(state, "register")),
        next = hidden("next", &next.encode()),
        username = esc(typed.username.unwrap_or("")),
    );
    let title = t!(
        "Create an account on {server}",
        server = state.config.server_name
    );
    Page::new(title, body).cookie(csrf.set.clone())
}

/// `GET /register`
pub(crate) async fn register_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<NextQuery>,
) -> Response {
    let next = Next::parse(q.next.as_deref());
    if !state.config.registration {
        return see_other(&next.login_path(&state));
    }
    if let Some(page) = crate::captcha::gate(&state, &headers, &next).await {
        return page;
    }
    let csrf = Csrf::of(&state, &headers);
    register_page(&state, &csrf, &next, Typed::default(), None)
        .await
        .render(&state)
}

/// The registration page again after its form that sends the email code was refused: the
/// error is about that form's address field, which keeps what was typed.
pub(crate) async fn register_mail_refused(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    address: Option<&str>,
    message: &str,
    status: StatusCode,
) -> Response {
    let typed = Typed {
        send_email: SendEmail::Refused(address),
        ..Typed::default()
    };
    let error = FormError::about(crate::registration_email::SEND_FIELDS, message);
    register_page(state, csrf, next, typed, Some(error))
        .await
        .status(status)
        .render(state)
}

/// The registration page after a registration code went to `address`: both forms hold the
/// address, so that the user enters only the code with the rest of the account, and the page
/// says where the code went. The checks of `POST /register/email` came first.
pub(crate) async fn register_after_code(
    state: &AppState,
    csrf: &Csrf,
    next: &Next,
    address: &str,
) -> Response {
    let typed = Typed {
        send_email: SendEmail::Sent(address),
        ..Typed::default()
    };
    register_page(state, csrf, next, typed, None)
        .await
        .render(state)
}

/// `POST /register`
pub(crate) async fn register_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let form = Params::parse(&body);
    if !state.config.registration {
        let next = form
            .as_ref()
            .map_or(Next::ACCOUNT, |f| Next::parse(f.get("next")));
        return pages::error_back(
            &state,
            StatusCode::FORBIDDEN,
            t!("Registration is closed"),
            t!("This server does not take new accounts here. If you have an account, sign in."),
            Back::login(&state, &next, t!("Sign in")),
        );
    }
    let Ok(form) = form else {
        return bad_form_back(
            &state,
            Back::register(&state, &Next::ACCOUNT, t!("Back to registration")),
        );
    };
    let next = Next::parse(form.get("next"));
    let csrf = Csrf::of(&state, &headers);
    let username = form.get("username");
    let typed = Typed {
        username,
        email: form.get("email"),
        send_email: SendEmail::Empty,
    };
    let refuse = async |error: FormError<'_>, status: StatusCode| {
        register_page(&state, &csrf, &next, typed, Some(error))
            .await
            .status(status)
            .render(&state)
    };
    if !check_form(&state, &headers, "register", form.get("csrf")) {
        return refuse(
            FormError::form(t!("The form had expired. Please try again.")),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    if let Some(page) = crate::captcha::gate(&state, &headers, &next).await {
        return page;
    }
    let (Some(username), Some(password)) = (username, form.get("password")) else {
        return refuse(
            FormError::about(
                &["username", "password", "password2"],
                t!("Choose a username and a password."),
            ),
            StatusCode::BAD_REQUEST,
        )
        .await;
    };
    if form.get("password2") != Some(password) {
        return refuse(
            FormError::about(
                &["password", "password2"],
                t!("The passwords are not the same."),
            ),
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    if state.limits.account_creation.check(&peer.0).is_err() {
        return refuse(
            FormError::form(t!(
                "Too many accounts were created from your address. Try again later."
            )),
            StatusCode::TOO_MANY_REQUESTS,
        )
        .await;
    }
    let localpart = new_localpart(username);
    // Names the name: the page has no script that takes the message away when another is typed.
    let taken = t!(
        "The username {name} is taken. Choose another one.",
        name = localpart
    );
    let mut evidence = match state
        .config
        .registration_policy
        .check_registration(&localpart, password, &form)
    {
        Ok(proof) => proof,
        Err((fields, msg)) => {
            return refuse(FormError::about(fields, &msg), StatusCode::BAD_REQUEST).await;
        }
    };
    match state.host.localpart_available(&localpart).await {
        Ok(Availability::Available) => {}
        Ok(Availability::Taken) => {
            return refuse(
                FormError::about(&["username"], &taken),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Ok(Availability::Invalid(reason)) => {
            return refuse(
                FormError::about(&["username"], &reason),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return unavailable(&state, e),
    }
    // The CAPTCHA proof checked above lives as long as every code it sent, so consuming it
    // after the email proof does not fail on time and leave the user without either.
    let verified_email = match crate::registration_email::verified(&state, &csrf, &form).await {
        Ok(email) => email,
        Err(HostError::Refused(reason)) => {
            return refuse(
                FormError::about(crate::registration_email::FIELDS, &reason),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(e) => return unavailable(&state, e),
    };
    evidence.verified_email = verified_email.as_deref();
    if let Some(page) = crate::captcha::consume(&state, &headers, &next).await {
        return page;
    }
    let failed = async |error: FormError<'_>, status: StatusCode| {
        let policy = &state.config.registration_policy;
        if !policy.requires_email() && policy.captcha.is_none() {
            return refuse(error, status).await;
        }
        let mut instructions = String::new();
        if policy.captcha.is_some() {
            instructions.push_str(&format!(
                "<p>{}</p>",
                t!("Complete the registration check again.")
            ));
        }
        if policy.requires_email() {
            instructions.push_str(&format!(
                "<p>{}</p>",
                t!("Request a new email code before submitting the form again.")
            ));
        }
        let body = format!(
            "{}{instructions}<p><a href=\"{}\">{}</a></p>",
            alert(Some(error.message)),
            esc(&next.register_path(&state)),
            t!("Return to registration")
        );
        Page::new(t!("Registration could not be completed"), body)
            .status(status)
            .render(&state)
    };
    let user = match state
        .host
        .register_user(
            NewUser {
                localpart,
                password: password.to_owned(),
            },
            evidence,
        )
        .await
    {
        Ok(user) => user,
        Err(HostError::Taken) => {
            return failed(
                FormError::about(&["username"], &taken),
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        Err(HostError::Refused(reason)) => {
            return failed(FormError::form(&reason), StatusCode::BAD_REQUEST).await;
        }
        Err(e) => {
            tracing::error!(error = %e, "account creation failed");
            return failed(
                FormError::form(t!(
                    "The server could not complete registration. Try again in a moment."
                )),
                StatusCode::SERVICE_UNAVAILABLE,
            )
            .await;
        }
    };
    tracing::info!(user_id = %user.user_id, "account created");
    match session::start_registered(&state, &user.user_id, next.authorization_request()).await {
        Ok(cookie) => {
            let mut resp = see_other(&next.path(&state));
            resp.headers_mut().append(http::header::SET_COOKIE, cookie);
            resp
        }
        Err(e) => unavailable(&state, e),
    }
}

/// A form that was not accepted: one that had expired (its CSRF token is not the browser's),
/// or that no page of ours sends. For a form whose page is known, [`bad_form_back`].
pub(crate) fn bad_form(state: &AppState) -> Response {
    pages::error(
        state,
        StatusCode::BAD_REQUEST,
        t!("Something went wrong"),
        t!("The form was not accepted. Go back, reload the page and try again."),
    )
}

/// A form that was not accepted, with a link back to its page to try again.
pub(crate) fn bad_form_back(state: &AppState, back: Back) -> Response {
    pages::error_back(
        state,
        StatusCode::BAD_REQUEST,
        t!("The form was not accepted"),
        t!("The form may have expired. Open it again and try once more."),
        back,
    )
}

/// The page for what the server could not do. It says no more than that; the reason is for the
/// log.
pub(crate) fn unavailable(state: &AppState, why: impl Into<Logged>) -> Response {
    let Logged = why.into();
    pages::error(
        state,
        StatusCode::SERVICE_UNAVAILABLE,
        t!("Something went wrong"),
        t!("The server could not complete this. Try again in a moment."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_never_leaves() {
        assert_eq!(
            Next::parse(Some("authorize:abc_DEF-1")),
            Next::Authorize("abc_DEF-1".into())
        );
        assert_eq!(
            Next::parse(Some("link:BCDFGHJK")),
            Next::Link("BCDFGHJK".into())
        );
        for odd in [
            "https://evil.org/",
            "//evil.org",
            "authorize:../../x",
            "authorize:a?b",
            "authorize:",
            "link:a/b",
            "",
        ] {
            assert_eq!(Next::parse(Some(odd)), Next::ACCOUNT, "{odd}");
        }
        assert_eq!(Next::parse(None), Next::ACCOUNT);
        for page in [
            AccountPage::Overview,
            AccountPage::Profile,
            AccountPage::Sessions,
            AccountPage::Session("ABC.d~1".into()),
            AccountPage::Session("a/b+c:d&e=f".into()),
            AccountPage::SignOut("XYZ".into()),
            AccountPage::Password,
            AccountPage::Email,
            AccountPage::CrossSigning,
        ] {
            let n = Next::Account(page);
            assert_eq!(Next::parse(Some(&n.encode())), n);
        }
        for odd in [
            "account:session:".to_owned(),
            format!("account:sign-out:{}", "A".repeat(256)),
        ] {
            assert_eq!(
                Next::parse(Some(&odd)),
                Next::Account(AccountPage::Sessions),
                "{odd}"
            );
        }
    }

    #[test]
    fn next_values_are_encoded_in_paths() {
        assert_eq!(
            query_value("account:session:a/b+c d&e=f%~"),
            "account:session:a%2Fb%2Bc%20d%26e%3Df%25~"
        );
        let decoded: Vec<(String, String)> =
            form_urlencoded::parse(format!("next={}", query_value("x:a+b&c=d")).as_bytes())
                .into_owned()
                .collect();
        assert_eq!(decoded, vec![("next".to_owned(), "x:a+b&c=d".to_owned())]);
    }

    #[test]
    fn new_localparts() {
        for typed in ["anna.smith", " @Anna.Smith:example.org ", "ANNA.SMITH"] {
            assert_eq!(new_localpart(typed), "anna.smith");
        }
        assert_eq!(new_localpart("Anna Smith"), "anna smith");
    }

    #[test]
    fn username_keys() {
        assert_eq!(username_key("@Alice:example.org"), "alice");
        assert_eq!(username_key(" alice "), "alice");
    }
}
