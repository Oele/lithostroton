//! The account pages (the specification's "Account management" of the OAuth 2.0 API,
//! MSC4191): where clients send users to see their profile and sessions, sign a session out,
//! change their password and confirm a reset of their cross-signing keys.
//!
//! The account management URL is `<issuer>account/`; it takes the specification's `action`
//! and `device_id` parameters and goes to the page for them.

// `Err` is the response to send, as axum handlers return it.
#![allow(clippy::result_large_err)]

use axum::{
    body::Bytes,
    extract::{Query, State},
    response::Response,
};
use http::{HeaderMap, StatusCode};
use serde::Deserialize;

use crate::{
    client,
    form::Params,
    host::{AccountDeactivation, Device, HostError, User},
    http_util::{Csrf, MONTHS, Peer, SESSION_COOKIE, check_form, civil, see_other, set_cookie},
    lang::{Lang, t},
    login::{AccountPage, Next, bad_form_back, is_device_ref, unavailable, username_key},
    pages::{self, Back, FormError, Page, esc, field, form_alert, hidden},
    session::{self, Current},
    state::AppState,
};

/// The actions of the specification that the account pages take.
pub(crate) const ACTIONS: [&str; 5] = [
    "org.matrix.profile",
    "org.matrix.devices_list",
    "org.matrix.device_view",
    "org.matrix.device_delete",
    "org.matrix.cross_signing_reset",
];
pub(crate) const DEACTIVATE: &str = "org.matrix.account_deactivate";

/// The display name field of the profile form, for the errors about it.
const DISPLAY_NAME: &[&str] = &["displayname"];

/// The longest display name accepted, in characters.
const MAX_DISPLAY_NAME: usize = 256;

/// A date for people, in UTC: `19 Nov 2026, 10:31 UTC`.
fn date(t: std::time::SystemTime) -> String {
    const MAANDEN: [&str; 12] = [
        "jan", "feb", "mrt", "apr", "mei", "jun", "jul", "aug", "sep", "okt", "nov", "dec",
    ];
    let months = match Lang::current() {
        Lang::En => MONTHS,
        Lang::Nl => MAANDEN,
    };
    let (y, mo, d, h, mi, _, _) = civil(t);
    format!("{d} {} {y}, {h:02}:{mi:02} UTC", months[mo - 1])
}

/// The signed-in browser, or the redirect to the sign-in page that comes back to `page`.
pub(crate) async fn signed_in(
    state: &AppState,
    headers: &HeaderMap,
    page: AccountPage,
) -> Result<Current, Response> {
    if !state.config.account_management {
        return Err(pages::not_found(state));
    }
    match session::current(state, headers).await {
        Ok(Some(c)) => Ok(c),
        Ok(None) => Err(see_other(&Next::Account(page).login_path(state))),
        Err(e) => Err(unavailable(state, e)),
    }
}

fn account_path(state: &AppState, page: AccountPage) -> String {
    Next::Account(page).path(state)
}

/// A form of an account page that was not accepted (it had expired, or is not one of ours),
/// with a link back to the page.
fn not_accepted(state: &AppState, page: AccountPage, label: &'static str) -> Response {
    bad_form_back(state, Back::to(state, &Next::Account(page), label))
}

/// The links between the account pages, and signing out of them.
fn nav(state: &AppState, csrf: &Csrf, current: &Current) -> String {
    let link = |page: AccountPage, label: &str| {
        format!(
            "<li><a href=\"{}\">{}</a></li>",
            esc(&account_path(state, page)),
            esc(label)
        )
    };
    format!(
        "{whoami}<nav aria-label=\"{account}\"><ul>{}{}{}{}{}{email}{identities}</ul></nav>\n",
        link(AccountPage::Overview, t!("Overview")),
        link(AccountPage::Profile, t!("Profile")),
        link(AccountPage::Sessions, t!("Sessions")),
        link(AccountPage::Password, t!("Password")),
        link(AccountPage::CrossSigning, t!("Reset cross-signing")),
        account = t!("Account"),
        identities = if state.host.external_identities().is_some() {
            link(AccountPage::Identities, t!("External sign-in"))
        } else {
            String::new()
        },
        email = if state.host.account_email().is_some() {
            link(AccountPage::Email, t!("Email addresses"))
        } else {
            String::new()
        },
        whoami = pages::signed_in_as(
            &current.user.user_id,
            &state.path("logout"),
            &csrf.token(state, "logout"),
            &Next::ACCOUNT.encode(),
        ),
    )
}

pub(crate) fn page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    title: &str,
    body: String,
) -> Page {
    Page::new(title, format!("{}{body}", nav(state, csrf, current))).cookie(csrf.set.clone())
}

#[derive(Deserialize)]
pub(crate) struct AccountQuery {
    action: Option<String>,
    device_id: Option<String>,
}

/// `GET /account/`: the account management URL. With an `action`, the page for it.
pub(crate) async fn overview(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<AccountQuery>,
) -> Response {
    let device = q.device_id.filter(|d| is_device_ref(d));
    let target = match (q.action.as_deref(), device) {
        (Some("org.matrix.profile"), _) => Some(AccountPage::Profile),
        (Some("org.matrix.devices_list"), _) => Some(AccountPage::Sessions),
        (Some("org.matrix.device_view"), Some(d)) => Some(AccountPage::Session(d)),
        (Some("org.matrix.device_delete"), Some(d)) => Some(AccountPage::SignOut(d)),
        (Some("org.matrix.device_view" | "org.matrix.device_delete"), None) => {
            Some(AccountPage::Sessions)
        }
        (Some("org.matrix.cross_signing_reset"), _) => Some(AccountPage::CrossSigning),
        (Some(DEACTIVATE), _)
            if state.config.account_management && state.host.account_deactivation().is_some() =>
        {
            Some(AccountPage::Deactivate)
        }
        _ => None,
    };
    if let Some(target) = target {
        // the page itself asks for sign-in, and comes back to itself
        return see_other(&account_path(&state, target));
    }
    let current = match signed_in(&state, &headers, AccountPage::Overview).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    let name = current
        .user
        .display_name
        .as_deref()
        .map(|n| format!(" ({})", esc(n)))
        .unwrap_or_default();
    let signed_in_at =
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(current.session.authenticated_at);
    let mut body = format!(
        "<div class=\"card\"><p>{who}</p>\n<p class=\"note\">{since}</p></div>\n<p>{here}</p>\n",
        who = t!(
            "Your Matrix ID is <strong class=\"uri\">{user}</strong>{name}.",
            user = esc(&current.user.user_id),
            name = name
        ),
        since = t!(
            "You signed in to these pages on {at}.",
            at = esc(&date(signed_in_at))
        ),
        here = t!(
            "Here you can change your display name, see the sessions signed in to your account \
             and sign them out, change your password, and allow a reset of your cross-signing \
             keys."
        ),
    );
    if state.host.account_deactivation().is_some() {
        body.push_str(&format!(
            "<p><a href=\"{}\">{}</a></p>\n",
            esc(&account_path(&state, AccountPage::Deactivate)),
            t!("Deactivate your account")
        ));
    }
    page(&state, &csrf, &current, t!("Your account"), body).render(&state)
}

// ---- profile ----

fn profile_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    error: Option<FormError>,
    saved: bool,
) -> Page {
    let action = esc(&account_path(state, AccountPage::Profile));
    let body = format!(
        "{alert}{saved}<form method=\"post\" action=\"{action}\">{csrf}\
         <label for=\"displayname\">{label}</label>\n\
         <input type=\"text\" id=\"displayname\" name=\"displayname\" value=\"{name}\" \
         maxlength=\"{MAX_DISPLAY_NAME}\" autocomplete=\"nickname\"{name_attrs}>\n\
         <p class=\"note\" id=\"displayname-help\">{help}</p>\n\
         <div class=\"actions\"><button type=\"submit\">{save}</button></div></form>\n",
        label = t!("Display name"),
        help = t!(
            "Others see this name beside your messages. Leave it empty to show your Matrix ID \
             instead."
        ),
        save = t!("Save"),
        alert = form_alert(error),
        name_attrs = field(error, "displayname", Some("displayname-help"), false),
        saved = if saved {
            format!("<p role=\"status\">{}</p>\n", t!("Saved."))
        } else {
            String::new()
        },
        csrf = hidden("csrf", &csrf.token(state, "profile")),
        name = esc(current.user.display_name.as_deref().unwrap_or("")),
    );
    page(state, csrf, current, t!("Profile"), body)
}

/// `GET /account/profile`
pub(crate) async fn profile_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::Profile).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    profile_page(&state, &csrf, &current, None, false).render(&state)
}

/// `POST /account/profile`
pub(crate) async fn profile_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let mut current = match signed_in(&state, &headers, AccountPage::Profile).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let back = || not_accepted(&state, AccountPage::Profile, t!("Back to your profile"));
    let Ok(form) = Params::parse(&body) else {
        return back();
    };
    if !check_form(&state, &headers, "profile", form.get("csrf")) {
        return back();
    }
    let csrf = Csrf::of(&state, &headers);
    let name = form
        .get("displayname")
        .map(str::trim)
        .filter(|n| !n.is_empty());
    if let Some(n) = name
        && (n.chars().count() > MAX_DISPLAY_NAME || n.chars().any(char::is_control))
    {
        return profile_page(
            &state,
            &csrf,
            &current,
            Some(FormError::about(
                DISPLAY_NAME,
                t!("That display name cannot be used."),
            )),
            false,
        )
        .status(StatusCode::BAD_REQUEST)
        .render(&state);
    }
    match state
        .host
        .set_display_name(&current.user.user_id, name)
        .await
    {
        Ok(()) => {}
        Err(HostError::Refused(reason)) => {
            let error = FormError::about(DISPLAY_NAME, &reason);
            return profile_page(&state, &csrf, &current, Some(error), false)
                .status(StatusCode::BAD_REQUEST)
                .render(&state);
        }
        Err(e) => return unavailable(&state, e),
    }
    tracing::info!(user_id = %current.user.user_id, "display name changed");
    current.user.display_name = name.map(str::to_owned);
    profile_page(&state, &csrf, &current, None, true).render(&state)
}

// ---- sessions ----

async fn client_name(state: &AppState, client_id: Option<&str>) -> Option<String> {
    let id = client_id?;
    match client::find(state, id).await {
        Ok(client) => client?.metadata.shown_name(),
        Err(e) => {
            tracing::warn!(error = ?e, "an account page does not say which app a session is of");
            None
        }
    }
}

fn session_name(d: &Device) -> String {
    if d.dehydrated {
        // its own name is an app's word for it
        return t!("Reserve device").to_owned();
    }
    d.display_name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| t!("A session without a name").to_owned())
}

fn sign_out_label(d: &Device) -> &'static str {
    if d.dehydrated {
        t!("Remove this device")
    } else {
        t!("Sign out this session")
    }
}

async fn session_details(state: &AppState, d: &Device) -> String {
    let mut rows = format!(
        "<dt>{}</dt><dd class=\"uri\">{}</dd>\n",
        t!("Device ID"),
        esc(&d.device_id)
    );
    if let Some(name) = client_name(state, d.client_id.as_deref()).await {
        rows.push_str(&format!(
            "<dt>{}</dt><dd>{} <span class=\"note\">{}</span></dd>\n",
            t!("Signed in through"),
            esc(&name),
            t!("(the name the app gave itself)")
        ));
    }
    if let Some(t) = d.last_seen {
        rows.push_str(&format!(
            "<dt>{}</dt><dd>{}</dd>\n",
            t!("Last active"),
            esc(&date(t))
        ));
    }
    if let Some(ip) = &d.last_seen_ip {
        rows.push_str(&format!(
            "<dt>{}</dt><dd class=\"uri\">{}</dd>\n",
            t!("Last address"),
            esc(ip)
        ));
    }
    let what = if d.dehydrated {
        format!(
            "<p>{}</p>\n",
            t!(
                "This is not a session. An app of yours keeps this device on the server, so that \
                 you can read messages that arrive while you are signed out everywhere. The app \
                 replaces it by itself."
            )
        )
    } else {
        String::new()
    };
    format!("{what}<dl>\n{rows}</dl>\n")
}

/// `GET /account/sessions`
pub(crate) async fn sessions(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::Sessions).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let devices = match state.host.devices(&current.user.user_id).await {
        Ok(d) => d,
        Err(e) => return unavailable(&state, e),
    };
    let csrf = Csrf::of(&state, &headers);
    let mut list = String::new();
    for d in &devices {
        list.push_str(&format!(
            "<li class=\"card\"><h2>{name}</h2>\n{details}\
             <p><a href=\"{signout}\">{sign_out}</a></p></li>\n",
            sign_out = sign_out_label(d),
            name = esc(&session_name(d)),
            details = session_details(&state, d).await,
            signout = esc(&account_path(
                &state,
                AccountPage::SignOut(d.device_id.clone())
            )),
        ));
    }
    let body = if devices.is_empty() {
        format!(
            "<p>{}</p>\n",
            t!("No sessions are signed in to your account.")
        )
    } else {
        format!(
            "<p>{}</p>\n<ul class=\"plain\">\n{list}</ul>\n",
            t!(
                "These sessions are signed in to your account. Sign out any you do not \
                 recognise."
            )
        )
    };
    page(&state, &csrf, &current, t!("Sessions"), body).render(&state)
}

#[derive(Deserialize)]
pub(crate) struct DeviceQuery {
    device_id: Option<String>,
}

async fn find_device(
    state: &AppState,
    user_id: &str,
    device_id: &str,
) -> Result<Option<Device>, HostError> {
    Ok(state
        .host
        .devices(user_id)
        .await?
        .into_iter()
        .find(|d| d.device_id == device_id))
}

fn no_such_session(state: &AppState, csrf: &Csrf, current: &Current) -> Response {
    page(
        state,
        csrf,
        current,
        t!("No such session"),
        format!(
            "<p>{}</p>\n",
            t!("That session is not signed in to your account (any more).")
        ),
    )
    .status(StatusCode::NOT_FOUND)
    .render(state)
}

/// `GET /account/session?device_id=`
pub(crate) async fn session_view(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeviceQuery>,
) -> Response {
    let Some(device_id) = q.device_id.filter(|d| is_device_ref(d)) else {
        return see_other(&account_path(&state, AccountPage::Sessions));
    };
    let current = match signed_in(&state, &headers, AccountPage::Session(device_id.clone())).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    let device = match find_device(&state, &current.user.user_id, &device_id).await {
        Ok(Some(d)) => d,
        Ok(None) => return no_such_session(&state, &csrf, &current),
        Err(e) => return unavailable(&state, e),
    };
    let body = format!(
        "<div class=\"card\"><h2>{name}</h2>\n{details}</div>\n\
         <p><a href=\"{signout}\">{sign_out}</a></p>\n",
        sign_out = sign_out_label(&device),
        name = esc(&session_name(&device)),
        details = session_details(&state, &device).await,
        signout = esc(&account_path(
            &state,
            AccountPage::SignOut(device.device_id.clone())
        )),
    );
    page(&state, &csrf, &current, t!("Session"), body).render(&state)
}

/// `GET /account/sign-out?device_id=`: the confirmation.
pub(crate) async fn sign_out_form(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DeviceQuery>,
) -> Response {
    let Some(device_id) = q.device_id.filter(|d| is_device_ref(d)) else {
        return see_other(&account_path(&state, AccountPage::Sessions));
    };
    let current = match signed_in(&state, &headers, AccountPage::SignOut(device_id.clone())).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    let device = match find_device(&state, &current.user.user_id, &device_id).await {
        Ok(Some(d)) => d,
        Ok(None) => return no_such_session(&state, &csrf, &current),
        Err(e) => return unavailable(&state, e),
    };
    let (title, consequence) = if device.dehydrated {
        (
            t!("Remove the reserve device?"),
            t!(
                "You may then be unable to read messages that arrive while you are signed out \
                 everywhere, until an app makes a new one."
            ),
        )
    } else {
        (
            t!("Sign out a session?"),
            t!(
                "Signing out ends this session: the device will need to sign in again, and it \
                 can no longer read new encrypted messages until it does."
            ),
        )
    };
    let body = format!(
        "<div class=\"card\"><h2>{name}</h2>\n{details}</div>\n\
         <p>{consequence}</p>\n\
         <div class=\"actions\"><form method=\"post\" action=\"{action}\">{csrf}{device}\
         <button type=\"submit\" class=\"danger\">{sign_out}</button></form>\n\
         <a href=\"{back}\">{keep}</a></div>\n",
        sign_out = sign_out_label(&device),
        keep = t!("Keep it"),
        name = esc(&session_name(&device)),
        details = session_details(&state, &device).await,
        action = esc(&state.path("account/sign-out")),
        csrf = hidden("csrf", &csrf.token(&state, "sign-out")),
        device = hidden("device_id", &device.device_id),
        back = esc(&account_path(&state, AccountPage::Sessions)),
    );
    page(&state, &csrf, &current, title, body).render(&state)
}

/// `POST /account/sign-out`
pub(crate) async fn sign_out_submit(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::Sessions).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let back = || not_accepted(&state, AccountPage::Sessions, t!("Back to your sessions"));
    let Ok(form) = Params::parse(&body) else {
        return back();
    };
    if !check_form(&state, &headers, "sign-out", form.get("csrf")) {
        return back();
    }
    let Some(device_id) = form.get("device_id") else {
        return back();
    };
    let csrf = Csrf::of(&state, &headers);
    match find_device(&state, &current.user.user_id, device_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return no_such_session(&state, &csrf, &current),
        Err(e) => return unavailable(&state, e),
    }
    if let Err(e) = session::sign_out_here(&state, &current, device_id).await {
        return unavailable(&state, e);
    }
    if let Err(e) = state
        .host
        .end_session(&current.user.user_id, device_id)
        .await
    {
        return unavailable(&state, e);
    }
    tracing::info!(user_id = %current.user.user_id, device_id, "session signed out from the account page");
    see_other(&account_path(&state, AccountPage::Sessions))
}

// ---- password ----

fn password_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    error: Option<FormError>,
    sign_out: bool,
) -> Page {
    let policy = &state.config.registration_policy;
    let (new_hint, new_help) = policy.password_help("new-help");
    let body = format!(
        "{alert}<form method=\"post\" action=\"{action}\">{csrf}\
         <input type=\"text\" name=\"username\" value=\"{user}\" autocomplete=\"username\" hidden>\n\
         <label for=\"current\">{current_label}</label>\n\
         <input type=\"password\" id=\"current\" name=\"current\" autocomplete=\"current-password\" \
         required{current_attrs}>\n\
         <label for=\"new\">{new_label}</label>\n\
         <input type=\"password\" id=\"new\" name=\"new\" autocomplete=\"new-password\" required{new_attrs}>\n{new_hint}\
         <label for=\"new2\">{new2_label}</label>\n\
         <input type=\"password\" id=\"new2\" name=\"new2\" autocomplete=\"new-password\" \
         required{new2_attrs}>\n\
         <p class=\"check\"><input type=\"checkbox\" id=\"sign_out\" name=\"sign_out\" value=\"1\"{checked} \
         aria-describedby=\"sign_out-help\"> <label for=\"sign_out\">{sign_out_label}</label></p>\n\
         <p class=\"note\" id=\"sign_out-help\">{sign_out_help}</p>\n\
         <div class=\"actions\"><button type=\"submit\">{change}</button></div></form>\n",
        current_label = t!("Current password"),
        new_label = t!("New password"),
        new2_label = t!("New password again"),
        sign_out_label = t!("Also sign out all your sessions"),
        sign_out_help = t!(
            "Every app and device signed in to your account will have to sign in again, with \
             the new password. Do this if someone else may know your password. A device whose \
             keys are not backed up can lose access to older encrypted messages."
        ),
        change = t!("Change password"),
        alert = form_alert(error),
        current_attrs = field(error, "current", None, false),
        new_attrs = field(error, "new", new_help, false),
        new2_attrs = field(error, "new2", None, false),
        action = esc(&account_path(state, AccountPage::Password)),
        csrf = hidden("csrf", &csrf.token(state, "password")),
        user = esc(&current.user.user_id),
        checked = if sign_out { " checked" } else { "" },
    );
    page(state, csrf, current, t!("Change your password"), body)
}

/// `GET /account/password`
pub(crate) async fn password_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::Password).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    // ticked by default, as the legacy API's `logout_devices` defaults to true
    password_page(&state, &csrf, &current, None, true).render(&state)
}

/// The password field of the forms that ask for it to confirm, for the errors about it.
const PASSWORD: &[&str] = &["password"];

/// Checks the password of the signed-in user, rate-limited like the sign-in form, and gives
/// the user it is of. `Err` is the message for the user.
pub(crate) async fn confirm_password(
    state: &AppState,
    peer: &Peer,
    user_id: &str,
    password: Option<&str>,
) -> Result<User, Result<&'static str, HostError>> {
    let Some(password) = password else {
        return Err(Ok(t!("Enter your password.")));
    };
    if state.limits.password_address.check(&peer.0).is_err()
        || state
            .limits
            .password_user
            .check(&username_key(user_id))
            .is_err()
    {
        return Err(Ok(t!("Too many attempts. Wait a minute and try again.")));
    }
    match state.host.check_password(user_id, password).await {
        Ok(Some(u)) if u.user_id == user_id => Ok(u),
        Ok(_) => Err(Ok(t!("That password is not right."))),
        Err(e) => Err(Err(e)),
    }
}

/// `POST /account/password`
pub(crate) async fn password_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::Password).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let back = || {
        not_accepted(
            &state,
            AccountPage::Password,
            t!("Back to the password form"),
        )
    };
    let Ok(form) = Params::parse(&body) else {
        return back();
    };
    if !check_form(&state, &headers, "password", form.get("csrf")) {
        return back();
    }
    let csrf = Csrf::of(&state, &headers);
    let sign_out = form.get("sign_out").is_some();
    let refuse = |error: FormError| {
        password_page(&state, &csrf, &current, Some(error), sign_out)
            .status(StatusCode::BAD_REQUEST)
            .render(&state)
    };
    const NEW: &[&str] = &["new", "new2"];
    let Some(new) = form.get("new") else {
        return refuse(FormError::about(NEW, t!("Choose a new password.")));
    };
    if form.get("new2") != Some(new) {
        return refuse(FormError::about(
            NEW,
            t!("The new passwords are not the same."),
        ));
    }
    if let Some(message) = state.config.registration_policy.password_error(new) {
        return refuse(FormError::about(NEW, &message));
    }
    match confirm_password(&state, &peer, &current.user.user_id, form.get("current")).await {
        Ok(_) => {}
        Err(Ok(msg)) => return refuse(FormError::about(&["current"], msg)),
        Err(Err(e)) => return unavailable(&state, e),
    }
    match state.host.set_password(&current.user.user_id, new).await {
        Ok(()) => {}
        Err(HostError::Refused(reason)) => return refuse(FormError::about(NEW, &reason)),
        Err(HostError::Unsupported) => {
            return refuse(FormError::form(t!(
                "This server does not let you change your password here."
            )));
        }
        Err(e) => return unavailable(&state, e),
    }
    tracing::info!(user_id = %current.user.user_id, "password changed");
    // other browsers signed in to these pages are signed out; this one gets a new session
    let cookie = match session::restart_all(&state, &current, new, sign_out).await {
        Ok(c) => c,
        Err(e) => return unavailable(&state, e),
    };
    let signed_out = if sign_out {
        sign_out_everything(&state, &current.user.user_id).await
    } else {
        String::new()
    };
    let Some(cookie) = cookie else {
        tracing::info!(user_id = %current.user.user_id, "the password was changed again meanwhile");
        return see_other(&Next::Account(AccountPage::Password).login_path(&state));
    };
    let message = format!(
        "<p>{}</p>\n{signed_out}",
        t!(
            "Your password is changed. Use the new one from now on. Other browsers signed in to \
             these pages are signed out."
        )
    );
    page(&state, &csrf, &current, t!("Password changed"), message)
        .cookie(Some(cookie))
        .render(&state)
}

/// Ends every session of the user (after a password change, if asked); says how it went.
async fn sign_out_everything(state: &AppState, user_id: &str) -> String {
    let sessions_link = format!(
        "<a href=\"{}\">{}</a>",
        esc(&account_path(state, AccountPage::Sessions)),
        t!("Sessions")
    );
    let devices = match state.host.devices(user_id).await {
        Ok(d) => d,
        Err(e) => {
            tracing::error!(error = %e, "listing devices after a password change failed");
            return format!(
                "<p class=\"alert\" role=\"alert\">{}</p>\n",
                t!(
                    "Your sessions could not be signed out. Sign them out on the {link} page.",
                    link = sessions_link
                )
            );
        }
    };
    let mut failed = 0;
    let mut sessions = 0;
    for d in &devices {
        sessions += usize::from(!d.dehydrated);
        if let Err(e) = state.host.end_session(user_id, &d.device_id).await {
            tracing::error!(error = %e, device_id = %d.device_id, "signing out a session failed");
            failed += 1;
        }
    }
    tracing::info!(
        user_id,
        signed_out = devices.len() - failed,
        failed,
        "sessions signed out after a password change"
    );
    match (sessions, failed) {
        (0, 0) => format!("<p>{}</p>\n", t!("No sessions were signed in.")),
        (1, 0) => format!("<p>{}</p>\n", t!("Your one session is signed out.")),
        (n, 0) => format!(
            "<p>{}</p>\n",
            t!("All your {n} sessions are signed out.", n = n.to_string())
        ),
        (_, f) => format!(
            "<p class=\"alert\" role=\"alert\">{}</p>\n",
            t!(
                "{n} of your sessions could not be signed out. Sign them out on the {link} page.",
                n = f.to_string(),
                link = sessions_link
            )
        ),
    }
}

// ---- account deactivation ----

async fn deactivation_session<'a>(
    state: &'a AppState,
    headers: &HeaderMap,
) -> Result<(&'a dyn AccountDeactivation, Current), Response> {
    let Some(host) = state.host.account_deactivation() else {
        return Err(pages::not_found(state));
    };
    Ok((
        host,
        signed_in(state, headers, AccountPage::Deactivate).await?,
    ))
}

fn deactivation_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    error: Option<FormError>,
    erase: bool,
) -> Page {
    let body = format!(
        "{alert}<p>{consequence}</p>\n\
         <form method=\"post\" action=\"{action}\">{csrf}\
         <input type=\"text\" name=\"username\" value=\"{user}\" autocomplete=\"username\" hidden>\n\
         <label for=\"password\">{password_label}</label>\n\
         <input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" \
         required{password_attrs}>\n\
         <p class=\"check\"><input type=\"checkbox\" id=\"erase\" name=\"erase\" value=\"1\"{checked} \
         aria-describedby=\"erase-help\"> <label for=\"erase\">{erase_label}</label></p>\n\
         <p class=\"note\" id=\"erase-help\">{erase_help}</p>\n\
         <div class=\"actions\"><button type=\"submit\" class=\"danger\">{deactivate}</button>\n\
         <a href=\"{back}\">{keep}</a></div></form>\n",
        consequence = t!(
            "Deactivating <strong>{user}</strong> ends all its sessions. You will no longer be \
             able to sign in or register this Matrix ID again.",
            user = esc(&current.user.user_id)
        ),
        password_label = t!("Your password, to confirm"),
        erase_label = t!("Also request erasure of my content"),
        erase_help = t!(
            "This server will hide your message content from people who join your rooms later. \
             Existing members and other servers may keep copies."
        ),
        deactivate = t!("Deactivate my account"),
        keep = t!("Keep my account"),
        alert = form_alert(error),
        password_attrs = field(error, "password", None, false),
        user = esc(&current.user.user_id),
        csrf = hidden(
            "csrf",
            &csrf.token(state, &format!("deactivate:{}", current.user.user_id))
        ),
        checked = if erase { " checked" } else { "" },
        action = esc(&account_path(state, AccountPage::Deactivate)),
        back = esc(&account_path(state, AccountPage::Overview)),
    );
    page(state, csrf, current, t!("Deactivate your account?"), body)
}

pub(crate) async fn deactivate_form(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let (_, current) = match deactivation_session(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    deactivation_page(&state, &Csrf::of(&state, &headers), &current, None, false).render(&state)
}

pub(crate) async fn deactivate_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (host, current) = match deactivation_session(&state, &headers).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let back = || {
        not_accepted(
            &state,
            AccountPage::Deactivate,
            t!("Back to the deactivation form"),
        )
    };
    let Ok(form) = Params::parse(&body) else {
        return back();
    };
    let user_id = &current.user.user_id;
    if !check_form(
        &state,
        &headers,
        &format!("deactivate:{user_id}"),
        form.get("csrf"),
    ) {
        return back();
    }
    let erase = match form.get("erase") {
        Some("1") => true,
        None => false,
        Some(_) => return back(),
    };
    match confirm_password(&state, &peer, user_id, form.get("password")).await {
        Ok(_) => {}
        Err(Ok(msg)) => {
            return deactivation_page(
                &state,
                &Csrf::of(&state, &headers),
                &current,
                Some(FormError::about(PASSWORD, msg)),
                erase,
            )
            .status(StatusCode::BAD_REQUEST)
            .render(&state);
        }
        Err(Err(e)) => return unavailable(&state, e),
    }
    // Revoke browser sessions first, so a failed store write cannot leave any valid after
    // the irreversible host operation. The host revokes device sessions in its transaction.
    if let Err(e) = session::invalidate_all(&state, user_id).await {
        return unavailable(&state, e);
    }
    if let Err(e) = host.deactivate_account(user_id, erase).await {
        return unavailable(&state, e);
    }
    tracing::info!(user_id, "account deactivated");
    Page::new(
        t!("Account deactivated"),
        format!(
            "<p>{}</p>\n",
            t!("Your account has been deactivated and all its sessions have ended.")
        ),
    )
    .cookie(Some(set_cookie(&state, SESSION_COOKIE, "", Some(0))))
    .render(&state)
}

// ---- cross-signing reset ----

fn cross_signing_page(
    state: &AppState,
    csrf: &Csrf,
    current: &Current,
    error: Option<FormError>,
) -> Page {
    let body = format!(
        "{alert}<p>{what}</p>\n\
         <ul><li>{people}</li>\n<li>{sessions}</li>\n<li>{messages}</li></ul>\n\
         <p>{stop}</p>\n\
         <form method=\"post\" action=\"{action}\">{csrf}\
         <input type=\"text\" name=\"username\" value=\"{user}\" autocomplete=\"username\" hidden>\n\
         <label for=\"password\">{password_label}</label>\n\
         <input type=\"password\" id=\"password\" name=\"password\" autocomplete=\"current-password\" \
         required{password_attrs}>\n\
         <div class=\"actions\"><button type=\"submit\" class=\"danger\">{allow}</button></div></form>\n",
        what = t!(
            "Your cross-signing keys are your identity for encrypted messages: other people and \
             your own devices trust you through them. Reset them only if you lost them, for \
             instance because you no longer have any signed-in device or your recovery key."
        ),
        people = t!(
            "People you talk to will see that your identity changed, and may have to verify you \
             again."
        ),
        sessions = t!("Your other sessions will have to be verified again."),
        messages = t!("Messages you cannot read now stay unreadable."),
        stop = t!(
            "If an app sent you here and you did not just ask to reset your identity, stop here."
        ),
        password_label = t!("Your password, to confirm"),
        allow = t!("Allow the reset"),
        alert = form_alert(error),
        password_attrs = field(error, "password", None, false),
        action = esc(&account_path(state, AccountPage::CrossSigning)),
        csrf = hidden("csrf", &csrf.token(state, "cross-signing")),
        user = esc(&current.user.user_id),
    );
    page(
        state,
        csrf,
        current,
        t!("Reset your cross-signing keys?"),
        body,
    )
}

/// `GET /account/cross-signing`
pub(crate) async fn cross_signing_form(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::CrossSigning).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let csrf = Csrf::of(&state, &headers);
    cross_signing_page(&state, &csrf, &current, None).render(&state)
}

/// `POST /account/cross-signing`: the user confirms with their password, the homeserver lets
/// the client replace the keys.
pub(crate) async fn cross_signing_submit(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let current = match signed_in(&state, &headers, AccountPage::CrossSigning).await {
        Ok(c) => c,
        Err(r) => return r,
    };
    let back = || {
        not_accepted(
            &state,
            AccountPage::CrossSigning,
            t!("Back to the cross-signing reset"),
        )
    };
    let Ok(form) = Params::parse(&body) else {
        return back();
    };
    if !check_form(&state, &headers, "cross-signing", form.get("csrf")) {
        return back();
    }
    let csrf = Csrf::of(&state, &headers);
    match confirm_password(&state, &peer, &current.user.user_id, form.get("password")).await {
        Ok(_) => {}
        Err(Ok(msg)) => {
            return cross_signing_page(
                &state,
                &csrf,
                &current,
                Some(FormError::about(PASSWORD, msg)),
            )
            .status(StatusCode::BAD_REQUEST)
            .render(&state);
        }
        Err(Err(e)) => return unavailable(&state, e),
    }
    if let Err(e) = state
        .host
        .allow_cross_signing_reset(&current.user.user_id)
        .await
    {
        return unavailable(&state, e);
    }
    tracing::info!(user_id = %current.user.user_id, "cross-signing reset allowed");
    page(
        &state,
        &csrf,
        &current,
        t!("Reset allowed"),
        format!(
            "<p>{}</p>\n",
            t!("Go back to your app and finish the reset there. It is allowed for a few minutes.")
        ),
    )
    .render(&state)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    #[test]
    fn dates() {
        assert_eq!(
            date(UNIX_EPOCH + Duration::from_secs(1_795_257_060)),
            "21 Nov 2026, 10:31 UTC"
        );
    }
}
