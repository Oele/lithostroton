//! The structure that makes the pages accessible (WCAG 2.2 AA): a language, a title that
//! names the page and says when it shows an error, one heading and main landmark, a label and
//! an autofill purpose for every field, and errors tied to the fields they are about.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use http::StatusCode;
use lithostroton::{OidcProvider, RateLimits, RegistrationTerms};

type Attrs = HashMap<String, String>;

/// The attributes of each `<tag>` element of the page, in order.
fn tags(html: &str, tag: &str) -> Vec<Attrs> {
    let open = format!("<{tag}");
    html.match_indices(&open)
        .filter_map(|(i, _)| {
            let rest = &html[i + open.len()..];
            if !rest.starts_with([' ', '>', '\n']) {
                return None;
            }
            Some(attrs(&rest[..rest.find('>')?]))
        })
        .collect()
}

/// `name="value"` and bare `name` attributes, as the pages write them.
fn attrs(mut rest: &str) -> Attrs {
    let mut out = Attrs::new();
    rest = rest.trim();
    while !rest.is_empty() {
        let end = rest
            .find(|c: char| c == '=' || c.is_whitespace())
            .unwrap_or(rest.len());
        let name = rest[..end].to_owned();
        rest = &rest[end..];
        if let Some(quoted) = rest.strip_prefix("=\"") {
            let close = quoted.find('"').expect("a closing quote");
            out.insert(name, quoted[..close].to_owned());
            rest = &quoted[close + 1..];
        } else {
            out.insert(name, String::new());
        }
        rest = rest.trim_start();
    }
    out
}

/// The fields a user sees: inputs that are not hidden, and selects.
fn fields(page: &Resp) -> Vec<Attrs> {
    tags(&page.body, "input")
        .into_iter()
        .filter(|f| {
            f.get("type").map(String::as_str) != Some("hidden") && !f.contains_key("hidden")
        })
        .chain(tags(&page.body, "select"))
        .collect()
}

fn field(page: &Resp, id: &str) -> Attrs {
    fields(page)
        .into_iter()
        .find(|f| f.get("id").map(String::as_str) == Some(id))
        .unwrap_or_else(|| panic!("no field {id} in {}", page.body))
}

fn title(page: &Resp) -> &str {
    let start = page.body.find("<title>").expect("a title") + "<title>".len();
    let end = page.body.find("</title>").expect("a title");
    &page.body[start..end]
}

/// `<html lang>`, a title that names the page (and says first when it shows an error), and
/// one `<h1>` and `<main>`.
fn assert_document(page: &Resp, name: &str) {
    assert!(
        page.body.starts_with("<!doctype html>\n<html lang=\"en\">"),
        "{}",
        page.body
    );
    let error = if page.status.is_success() {
        ""
    } else {
        "Error: "
    };
    assert_eq!(title(page), format!("{error}{name} · example.org"));
    assert_eq!(page.body.matches("<h1").count(), 1, "{}", page.body);
    assert!(
        page.body.contains(&format!("<h1>{name}</h1>")),
        "{}",
        page.body
    );
    assert_eq!(page.body.matches("<main").count(), 1, "{}", page.body);
}

/// Every field has an ID of its own and a `<label for>` it; a checkbox may sit in its label.
fn assert_labelled(page: &Resp) {
    let labels: HashSet<String> = tags(&page.body, "label")
        .into_iter()
        .filter_map(|l| l.get("for").cloned())
        .collect();
    let mut ids = HashSet::new();
    for f in fields(page) {
        let id = f
            .get("id")
            .unwrap_or_else(|| panic!("a field without an ID: {f:?} in {}", page.body))
            .clone();
        assert!(ids.insert(id.clone()), "two fields with the ID {id}");
        if f.get("type").map(String::as_str) != Some("checkbox") {
            assert!(labels.contains(&id), "no label for {id} in {}", page.body);
        }
    }
    for id in &labels {
        assert!(ids.contains(id), "a label for no field: {id}");
    }
}

fn assert_autocomplete(page: &Resp, id: &str, purpose: &str) {
    let f = field(page, id);
    assert_eq!(
        f.get("autocomplete").map(String::as_str),
        Some(purpose),
        "{id}: {f:?}"
    );
}

/// The field is tied to the error above the form: described by it, and invalid if the error
/// is about it.
fn assert_tied_to_error(page: &Resp, id: &str, invalid: bool) {
    assert!(
        page.body
            .contains("<p class=\"alert\" role=\"alert\" id=\"error\">"),
        "{}",
        page.body
    );
    let f = field(page, id);
    let described = f.get("aria-describedby").cloned().unwrap_or_default();
    assert!(
        described.split(' ').any(|d| d == "error"),
        "{id} is not described by the error: {f:?}"
    );
    assert_eq!(
        f.get("aria-invalid").map(String::as_str),
        invalid.then_some("true"),
        "{id}: {f:?}"
    );
}

fn assert_untouched_by_error(page: &Resp, id: &str) {
    let f = field(page, id);
    let described = f.get("aria-describedby").cloned().unwrap_or_default();
    assert!(!described.split(' ').any(|d| d == "error"), "{id}: {f:?}");
    assert!(!f.contains_key("aria-invalid"), "{id}: {f:?}");
}

fn focused(page: &Resp) -> Vec<String> {
    fields(page)
        .into_iter()
        .filter(|f| f.contains_key("autofocus"))
        .filter_map(|f| f.get("id").cloned())
        .collect()
}

/// A lab with every page: registration with an invitation, terms and email, verified
/// addresses, external sign-in.
async fn full_lab() -> Lab {
    Lab::with_host(
        |c| {
            c.registration = true;
            c.rate_limits = RateLimits::unlimited();
            c.registration_policy.require_token = true;
            c.registration_policy.require_email = true;
            c.registration_policy.minimum_password_length = 8;
            c.registration_policy.terms = Some(RegistrationTerms {
                version: "1".into(),
                url: "https://example.org/terms".parse().unwrap(),
            });
            c.oidc_providers.push(OidcProvider::new(
                "sso",
                "Example SSO",
                "https://id.example.com",
                "client",
                None,
            ));
        },
        |host| {
            host.enable_account_email();
            host.enable_external_identities();
        },
    )
    .await
}

#[tokio::test]
async fn the_pages_have_a_language_a_title_a_heading_and_labelled_fields() {
    let lab = full_lab().await;
    let mut guest = lab.browser();
    for (path, name) in [
        ("login", "Sign in to example.org"),
        ("register", "Create an account on example.org"),
        ("recover", "Recover your account"),
        ("link", "Sign in a device"),
    ] {
        let page = guest.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        assert_document(&page, name);
        assert_labelled(&page);
    }
    let mut b = lab.browser();
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    for (path, name) in [
        ("account/", "Your account"),
        ("account/profile", "Profile"),
        ("account/sessions", "Sessions"),
        ("account/password", "Change your password"),
        ("account/email", "Email addresses"),
        ("account/identities", "External sign-in"),
        ("account/cross-signing", "Reset your cross-signing keys?"),
        ("account/deactivate", "Deactivate your account?"),
    ] {
        let page = b.get(path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
        assert_document(&page, name);
        assert_labelled(&page);
    }
    let page = guest.get("no-such-page").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert_document(&page, "Not found");
    assert_eq!(title(&page), "Error: Not found · example.org");
}

#[tokio::test]
async fn fields_say_what_they_take_for_autofill() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let login = b.get("login").await;
    assert_autocomplete(&login, "username", "username");
    assert_autocomplete(&login, "password", "current-password");
    let register = b.get("register").await;
    assert_autocomplete(&register, "username", "username");
    assert_autocomplete(&register, "password", "new-password");
    assert_autocomplete(&register, "password2", "new-password");
    assert_autocomplete(&register, "send-email", "email");
    assert_autocomplete(&register, "email", "email");
    assert_autocomplete(&register, "email-code", "one-time-code");
    let recover = b.get("recover").await;
    assert_autocomplete(&recover, "recover-address", "email");
    assert_autocomplete(&recover, "recover-code", "one-time-code");
    assert_autocomplete(&recover, "recover-new", "new-password");
    assert_autocomplete(&recover, "recover-new2", "new-password");
    assert_autocomplete(&b.get("link").await, "code", "one-time-code");
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let password = b.get("account/password").await;
    assert_autocomplete(&password, "current", "current-password");
    assert_autocomplete(&password, "new", "new-password");
    assert_autocomplete(&password, "new2", "new-password");
    let email = b.get("account/email").await;
    assert_autocomplete(&email, "send-address", "email");
    assert_autocomplete(&email, "send-current", "current-password");
    assert_autocomplete(&email, "verify-code", "one-time-code");
    for page in ["account/deactivate", "account/cross-signing"] {
        assert_autocomplete(&b.get(page).await, "password", "current-password");
    }
    // the password forms carry the username for password managers
    assert!(password.body.contains(
        "<input type=\"text\" name=\"username\" value=\"@alice:example.org\" autocomplete=\"username\" hidden>"
    ));
}

#[tokio::test]
async fn sign_in_errors_are_tied_to_the_fields() {
    let lab = Lab::new().await;
    let mut b = lab.browser();
    let r = b.login("login", "alice", "wrong password").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(title(&r), "Error: Sign in to example.org · example.org");
    assert!(r.body.contains("Wrong username or password."));
    assert_tied_to_error(&r, "username", true);
    assert_tied_to_error(&r, "password", true);
    assert_eq!(field(&r, "username").get("value").unwrap(), "alice");
    assert_eq!(focused(&r), ["username"]);
    // an error about the whole form describes the field the page focuses, and marks nothing
    let r = b
        .post(
            "login",
            &[
                ("csrf", "expired"),
                ("next", "account"),
                ("username", "alice"),
                ("password", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_tied_to_error(&r, "username", false);
    assert_untouched_by_error(&r, "password");
    assert_eq!(focused(&r), ["username"]);
    // without an error: no error to point at, and no error in the title
    let page = b.get("login").await;
    assert_eq!(title(&page), "Sign in to example.org · example.org");
    assert!(!page.body.contains("role=\"alert\""));
    assert_untouched_by_error(&page, "username");
    assert_untouched_by_error(&page, "password");
}

#[tokio::test]
async fn registration_errors_are_tied_to_the_fields_and_keep_what_was_typed() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let page = b.get("register").await;
    assert_eq!(
        field(&page, "username").get("aria-describedby").unwrap(),
        "username-help"
    );
    assert_eq!(
        field(&page, "password").get("aria-describedby").unwrap(),
        "password-help"
    );
    assert!(page.body.contains("id=\"password-help\""));
    let csrf = hidden_in(
        page.body
            .split("action=\"/_lithostroton/register\"")
            .nth(1)
            .unwrap(),
        "csrf",
    )
    .unwrap();
    let r = b
        .post(
            "register",
            &[
                ("csrf", &csrf),
                ("next", "account"),
                ("username", "bob"),
                ("email", "bob@example.org"),
                ("email_code", "not-sent-back"),
                ("password", "first password"),
                ("password2", "second password"),
                ("registration_token", "invitation"),
                ("accept_terms", "yes"),
                ("terms_version", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(title(&r).starts_with("Error: "));
    assert!(r.body.contains("The passwords are not the same."));
    assert_tied_to_error(&r, "password", true);
    assert_tied_to_error(&r, "password2", true);
    // the help text stays
    assert_eq!(
        field(&r, "password").get("aria-describedby").unwrap(),
        "error password-help"
    );
    assert_untouched_by_error(&r, "username");
    assert_eq!(focused(&r), ["password"]);
    // what was typed comes back, but for passwords and codes
    assert_eq!(field(&r, "username").get("value").unwrap(), "bob");
    assert_eq!(field(&r, "email").get("value").unwrap(), "bob@example.org");
    assert!(!r.body.contains("not-sent-back"));
    assert!(!r.body.contains("first password"));
    // an error of the registration policy is tied to its field
    let r = b
        .post(
            "register",
            &[
                ("csrf", &csrf),
                ("next", "account"),
                ("username", "bob"),
                ("password", "a password"),
                ("password2", "a password"),
                ("registration_token", "invitation"),
                ("terms_version", "1"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body.contains("accept the current server terms"),
        "{}",
        r.body
    );
    assert_tied_to_error(&r, "accept-terms", true);
    assert_eq!(focused(&r), ["accept-terms"]);
}

#[tokio::test]
async fn account_and_device_errors_are_tied_to_the_fields() {
    let lab = Lab::new().await;
    let mut b = lab.browser();
    let r = b.get("link?code=WRONGCODE").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND);
    assert_eq!(title(&r), "Error: Sign in a device · example.org");
    assert_tied_to_error(&r, "code", true);
    assert_eq!(field(&r, "code").get("value").unwrap(), "WRONGCODE");
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = b.get("account/password").await;
    let csrf = hidden_in(
        page.body
            .split("action=\"/_lithostroton/account/password\"")
            .nth(1)
            .unwrap(),
        "csrf",
    )
    .unwrap();
    let r = b
        .post(
            "account/password",
            &[
                ("csrf", &csrf),
                ("current", "not the password"),
                ("new", "a new password"),
                ("new2", "a new password"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_eq!(title(&r), "Error: Change your password · example.org");
    assert_tied_to_error(&r, "current", true);
    assert_untouched_by_error(&r, "new");
    assert_eq!(focused(&r), ["current"]);
    let r = b
        .post(
            "account/password",
            &[
                ("csrf", &csrf),
                ("current", PASSWORD),
                ("new", "a new password"),
                ("new2", "another password"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_tied_to_error(&r, "new", true);
    assert_tied_to_error(&r, "new2", true);
    assert_untouched_by_error(&r, "current");
    assert_eq!(focused(&r), ["new"]);
}
