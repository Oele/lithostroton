//! The structure that makes the pages accessible (WCAG 2.2 AA): a language, a title that
//! names the page and says when it shows an error, one heading and main landmark, a label and
//! an autofill purpose for every field, and errors tied to the fields they are about.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use std::collections::{HashMap, HashSet};

use common::*;
use http::StatusCode;
use lithostroton::{
    ExternalIdentities, OidcProvider, RateLimit, RateLimits, RegistrationTerms, VerifiedIdentity,
};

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

/// The `href`s of the links in the page's main content.
fn links(page: &Resp) -> Vec<String> {
    let main = page.body.find("<main>").expect("a main landmark");
    tags(&page.body[main..], "a")
        .into_iter()
        .filter_map(|a| a.get("href").cloned())
        .collect()
}

/// The page says what went wrong and links back to `href`, a path of Lithostroton's own.
fn assert_back_link(page: &Resp, href: &str) {
    assert!(href.starts_with(&format!("{PREFIX}/")), "{href}");
    assert!(page.body.contains("role=\"alert\""), "{}", page.body);
    assert!(
        links(page).iter().any(|l| l == href),
        "no link to {href} in {}",
        page.body
    );
}

/// The error comes right before the form that posts `action` to `path`.
fn assert_alert_above(page: &Resp, path: &str, action: &str) {
    let form = page
        .body
        .find(&format!(
            "action=\"{PREFIX}/{path}\"><input type=\"hidden\" name=\"csrf\""
        ))
        .and_then(|_| {
            let needle = format!("name=\"action\" value=\"{action}\"");
            page.body.find(&needle)
        })
        .expect("the form");
    let alert = page.body.find("id=\"error\"").expect("an alert");
    let before = &page.body[alert..form];
    assert_eq!(before.matches("<form").count(), 1, "{}", page.body);
}

/// The CSRF token of the form that posts to `path`.
fn csrf_for(page: &Resp, path: &str) -> String {
    let action = format!("action=\"{PREFIX}/{path}\"");
    hidden_in(
        page.body
            .split(&action)
            .nth(1)
            .unwrap_or_else(|| panic!("no form for {path} in {}", page.body)),
        "csrf",
    )
    .unwrap()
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
async fn every_form_for_a_new_password_says_how_long_it_has_to_be() {
    let said = "Use at least 8 characters.";
    let lab = full_lab().await;
    let mut b = lab.browser();
    let register = b.get("register").await;
    let recover = b.get("recover").await;
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let change = b.get("account/password").await;
    for (page, id, help) in [
        (&register, "password", "password-help"),
        (&recover, "recover-new", "recover-new-help"),
        (&change, "new", "new-help"),
    ] {
        assert_eq!(page.body.matches(said).count(), 1, "{}", page.body);
        assert!(
            page.body
                .contains(&format!("<p class=\"note\" id=\"{help}\">{said}</p>"))
        );
        assert_eq!(field(page, id).get("aria-describedby").unwrap(), help);
    }
    // a server that takes any length says nothing about it
    let lab = Lab::with_host(
        |c| c.registration = true,
        |host| {
            host.enable_account_email();
        },
    )
    .await;
    let mut b = lab.browser();
    let register = b.get("register").await;
    let recover = b.get("recover").await;
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let change = b.get("account/password").await;
    for (page, id) in [
        (&register, "password"),
        (&recover, "recover-new"),
        (&change, "new"),
    ] {
        assert!(!page.body.contains("Use at least"), "{}", page.body);
        assert!(!field(page, id).contains_key("aria-describedby"));
    }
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
        "username-rule username-help"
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

/// The field is described by the status message `status` that says where a code went, and
/// nothing marks it invalid.
fn assert_told_where_the_code_went(page: &Resp, id: &str, status: &str) {
    assert!(
        page.body
            .contains(&format!("<p role=\"status\" id=\"{status}\">")),
        "{}",
        page.body
    );
    let f = field(page, id);
    assert_eq!(
        f.get("aria-describedby").map(String::as_str),
        Some(status),
        "{id}: {f:?}"
    );
    assert!(!f.contains_key("aria-invalid"), "{id}: {f:?}");
    assert!(!page.body.contains("role=\"alert\""), "{}", page.body);
}

/// WCAG 3.3.7: the step after a code was sent holds the address it went to, in labelled
/// fields that say what they take, and says where the code went.
#[tokio::test]
async fn the_steps_after_a_code_was_sent_hold_the_address() {
    let lab = full_lab().await;
    let mut guest = lab.browser();
    let page = guest.get("register").await;
    let r = guest
        .submit(&page, "register/email", "", &[("email", "new@example.org")])
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_document(&r, "Create an account on example.org");
    assert_labelled(&r);
    assert_autocomplete(&r, "send-email", "email");
    assert_autocomplete(&r, "email", "email");
    assert_autocomplete(&r, "email-code", "one-time-code");
    for id in ["send-email", "email"] {
        assert_eq!(field(&r, id).get("value").unwrap(), "new@example.org");
    }
    assert_told_where_the_code_went(&r, "email-code", "email-sent");
    assert_eq!(focused(&r), ["username"]);

    let page = guest.get("recover").await;
    let r = guest
        .submit(
            &page,
            "recover",
            "value=\"request\"",
            &[("address", "someone@example.org")],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_document(&r, "Recover your account");
    assert_labelled(&r);
    assert_autocomplete(&r, "recover-address", "email");
    assert_autocomplete(&r, "recover-code", "one-time-code");
    assert_eq!(
        field(&r, "recover-address").get("value").unwrap(),
        "someone@example.org"
    );
    assert_told_where_the_code_went(&r, "recover-code", "recover-sent");
    assert_eq!(focused(&r), ["recover-code"]);

    let mut b = lab.browser();
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = b.get("account/email").await;
    assert_eq!(focused(&page), Vec::<String>::new());
    let r = b
        .submit(
            &page,
            "account/email",
            "value=\"send\"",
            &[("address", "new@example.org"), ("current", PASSWORD)],
        )
        .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_document(&r, "Email addresses");
    assert_labelled(&r);
    for id in ["send-address", "verify-address"] {
        assert_autocomplete(&r, id, "email");
        assert_eq!(field(&r, id).get("value").unwrap(), "new@example.org");
    }
    assert_autocomplete(&r, "verify-code", "one-time-code");
    assert_autocomplete(&r, "verify-current", "current-password");
    assert_told_where_the_code_went(&r, "verify-code", "verify-sent");
    assert_eq!(focused(&r), ["verify-code"]);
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

#[tokio::test]
async fn email_address_errors_are_tied_to_the_fields_and_keep_the_address() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let r = b.login("login?next=account", "alice", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let page = b.get("account/email").await;
    let csrf = csrf_for(&page, "account/email");
    let post = async |b: &mut Browser<'_>, fields: &[(&str, &str)]| {
        let mut fields = fields.to_vec();
        fields.push(("csrf", &csrf));
        b.post("account/email", &fields).await
    };

    // an address that is not one: tied to the address of its form, which keeps it
    let r = post(
        &mut b,
        &[
            ("action", "send"),
            ("address", "not an address"),
            ("current", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "Email addresses");
    assert_labelled(&r);
    assert!(r.body.contains("Enter a valid email address."));
    assert_tied_to_error(&r, "send-address", true);
    assert_untouched_by_error(&r, "send-current");
    assert_untouched_by_error(&r, "verify-address");
    assert_eq!(field(&r, "send-address")["value"], "not an address");
    assert!(!field(&r, "verify-address").contains_key("value"));
    assert_eq!(focused(&r), ["send-address"]);
    assert_alert_above(&r, "account/email", "send");
    assert!(!r.body.contains(PASSWORD));

    // a wrong password: tied to the password of its form; the address stays, the code does not
    let r = post(
        &mut b,
        &[
            ("action", "verify"),
            ("address", "new@example.org"),
            ("code", "code-not-sent-back"),
            ("current", "not the password"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("That password is not right."));
    assert_tied_to_error(&r, "verify-current", true);
    assert_untouched_by_error(&r, "verify-address");
    assert_eq!(field(&r, "verify-address")["value"], "new@example.org");
    assert!(!r.body.contains("code-not-sent-back"));
    assert!(!r.body.contains("not the password"));
    assert_eq!(focused(&r), ["verify-current"]);
    assert_alert_above(&r, "account/email", "verify");

    // a code that cannot be one, and one that does not verify the address
    let r = post(
        &mut b,
        &[
            ("action", "verify"),
            ("address", "new@example.org"),
            ("code", "short"),
            ("current", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_tied_to_error(&r, "verify-code", true);
    assert_untouched_by_error(&r, "verify-address");
    let wrong = "BBBB-BBBB-BBBB-BBBB".to_owned();
    let r = post(
        &mut b,
        &[
            ("action", "verify"),
            ("address", "new@example.org"),
            ("code", &wrong),
            ("current", PASSWORD),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_tied_to_error(&r, "verify-code", true);
    assert_tied_to_error(&r, "verify-address", true);
    assert_eq!(focused(&r), ["verify-code"]);
    assert!(!r.body.contains(&wrong));

    // removing an address with a wrong password keeps it selected
    for address in ["alice@example.org", "second@example.org"] {
        let fields = [
            ("action", "send"),
            ("address", address),
            ("current", PASSWORD),
        ];
        assert_eq!(post(&mut b, &fields).await.status, StatusCode::OK);
        let code = lab.host.take_email_code(address).unwrap().code;
        let fields = [
            ("action", "verify"),
            ("address", address),
            ("code", &code),
            ("current", PASSWORD),
        ];
        assert_eq!(post(&mut b, &fields).await.status, StatusCode::SEE_OTHER);
    }
    let r = post(
        &mut b,
        &[
            ("action", "remove"),
            ("address", "second@example.org"),
            ("current", "not the password"),
        ],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_tied_to_error(&r, "remove-current", true);
    assert!(
        r.body
            .contains("<option selected>second@example.org</option>")
    );
    assert!(r.body.contains("<option>alice@example.org</option>"));
    assert_alert_above(&r, "account/email", "remove");

    // a form that had expired goes back to its page
    let r = b
        .post(
            "account/email",
            &[
                ("csrf", "expired"),
                ("action", "send"),
                ("address", "new@example.org"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(&r, &format!("{PREFIX}/account/email"));
}

#[tokio::test]
async fn too_many_codes_is_an_error_about_the_form_that_sends_them() {
    let lab = Lab::with_host(
        |c| {
            c.registration = true;
            c.registration_policy.require_email = true;
            c.rate_limits = RateLimits::unlimited();
            c.rate_limits.mail_per_ip = RateLimit::new(1, 60 * MINUTE);
        },
        |host| host.enable_account_email(),
    )
    .await;
    let mut b = lab.browser();
    b.login("login?next=account", "alice", PASSWORD).await;
    let send = async |b: &mut Browser<'_>, address: &str| {
        let page = b.get("account/email").await;
        let fields = [
            ("csrf", csrf_for(&page, "account/email")),
            ("action", "send".to_owned()),
            ("address", address.to_owned()),
            ("current", PASSWORD.to_owned()),
        ];
        let fields: Vec<(&str, &str)> = fields.iter().map(|(k, v)| (*k, v.as_str())).collect();
        b.post("account/email", &fields).await
    };
    assert_eq!(send(&mut b, "a@example.org").await.status, StatusCode::OK);
    let r = send(&mut b, "b@example.org").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_document(&r, "Email addresses");
    assert!(r.body.contains("Wait a few minutes"), "{}", r.body);
    assert_tied_to_error(&r, "send-address", false);
    assert_untouched_by_error(&r, "send-current");
    assert_eq!(field(&r, "send-address")["value"], "b@example.org");
    assert_eq!(focused(&r), ["send-address"]);
    assert_alert_above(&r, "account/email", "send");

    // the same for the registration code, on the registration page
    let mut guest = lab.browser();
    let page = guest.get("register").await;
    let r = guest
        .post(
            "register/email",
            &[
                ("csrf", &csrf_for(&page, "register/email")),
                ("next", "account"),
                ("email", "c@example.org"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_document(&r, "Create an account on example.org");
    assert_tied_to_error(&r, "send-email", true);
    assert_eq!(field(&r, "send-email")["value"], "c@example.org");
    assert_eq!(focused(&r), ["send-email"]);
}

#[tokio::test]
async fn registration_email_errors_are_tied_to_the_field_and_keep_the_address() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let page = b.get("register").await;
    assert_untouched_by_error(&page, "send-email");
    let r = b
        .post(
            "register/email",
            &[
                ("csrf", &csrf_for(&page, "register/email")),
                ("next", "account"),
                ("email", "not-an-address"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "Create an account on example.org");
    assert_labelled(&r);
    assert!(r.body.contains("Enter a valid email address."));
    assert_tied_to_error(&r, "send-email", true);
    assert_untouched_by_error(&r, "username");
    assert_untouched_by_error(&r, "email");
    assert_eq!(field(&r, "send-email")["value"], "not-an-address");
    assert_eq!(field(&r, "email")["value"], "");
    assert_eq!(focused(&r), ["send-email"]);

    // a form that had expired goes back to the registration of the same request
    let r = b
        .post(
            "register/email",
            &[
                ("csrf", "expired"),
                ("next", "authorize:some-request"),
                ("email", "bob@example.org"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(
        &r,
        &format!("{PREFIX}/register?next=authorize:some-request"),
    );
    // and never anywhere else
    let r = b
        .post(
            "register/email",
            &[
                ("csrf", "expired"),
                ("next", "https://evil.example/"),
                ("email", "bob@example.org"),
            ],
        )
        .await;
    assert_back_link(&r, &format!("{PREFIX}/register?next=account"));
    assert!(!r.body.contains("evil.example"));
}

#[tokio::test]
async fn recovery_errors_are_tied_to_the_fields() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let page = b.get("recover").await;
    let csrf = csrf_for(&page, "recover");
    let post = async |b: &mut Browser<'_>, fields: &[(&str, &str)]| {
        let mut fields = fields.to_vec();
        fields.push(("csrf", &csrf));
        b.post("recover", &fields).await
    };

    let r = post(
        &mut b,
        &[("action", "request"), ("address", "nobody at all")],
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "Recover your account");
    assert_labelled(&r);
    assert!(r.body.contains("Enter a valid email address."));
    assert_tied_to_error(&r, "recover-address", true);
    assert_untouched_by_error(&r, "recover-code");
    assert_eq!(field(&r, "recover-address")["value"], "nobody at all");
    assert_eq!(focused(&r), ["recover-address"]);
    assert_alert_above(&r, "recover", "request");

    let reset = |code: &'static str, new2: &'static str| {
        [
            ("action", "reset"),
            ("code", code),
            ("new", "a new password"),
            ("new2", new2),
        ]
    };
    let r = post(&mut b, &reset("code-not-sent-back", "another password")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(r.body.contains("The new passwords are not the same."));
    assert_tied_to_error(&r, "recover-new", true);
    assert_tied_to_error(&r, "recover-new2", true);
    assert_untouched_by_error(&r, "recover-code");
    assert_untouched_by_error(&r, "recover-address");
    assert_eq!(focused(&r), ["recover-new"]);
    assert_alert_above(&r, "recover", "reset");
    for typed in ["code-not-sent-back", "a new password", "another password"] {
        assert!(!r.body.contains(typed), "{typed}");
    }

    let r = post(&mut b, &reset("code-not-sent-back", "a new password")).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert!(
        r.body
            .contains("The recovery code is invalid or has expired.")
    );
    assert_tied_to_error(&r, "recover-code", true);
    assert_untouched_by_error(&r, "recover-new");
    assert_eq!(focused(&r), ["recover-code"]);
    assert!(!r.body.contains("code-not-sent-back"));

    let r = b
        .post(
            "recover",
            &[
                ("csrf", "expired"),
                ("action", "request"),
                ("address", "a@example.org"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(&r, &format!("{PREFIX}/recover"));
}

#[tokio::test]
async fn too_many_recovery_attempts_is_an_error_about_the_reset_form() {
    let lab = Lab::with_host(
        |c| {
            c.rate_limits = RateLimits::unlimited();
            c.rate_limits.password_per_address = RateLimit::new(1, 60 * MINUTE);
        },
        |host| host.enable_account_email(),
    )
    .await;
    let mut b = lab.browser();
    let page = b.get("recover").await;
    let csrf = csrf_for(&page, "recover");
    let fields = [
        ("csrf", csrf.as_str()),
        ("action", "reset"),
        ("code", "code-not-sent-back"),
        ("new", "a new password"),
        ("new2", "a new password"),
    ];
    assert_eq!(
        b.post("recover", &fields).await.status,
        StatusCode::BAD_REQUEST
    );
    let r = b.post("recover", &fields).await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_document(&r, "Recover your account");
    assert!(r.body.contains("Too many attempts."), "{}", r.body);
    // about the whole form: the field the page focuses is described, nothing is marked
    assert_tied_to_error(&r, "recover-code", false);
    assert_untouched_by_error(&r, "recover-new");
    assert_untouched_by_error(&r, "recover-address");
    assert_eq!(focused(&r), ["recover-code"]);
    assert_alert_above(&r, "recover", "reset");
}

/// The lab of [`full_lab`] with alice's account linked to an identity at its provider.
async fn linked_lab() -> Lab {
    let lab = full_lab().await;
    let revision = lab
        .host
        .account_revision(&lab.alice)
        .await
        .unwrap()
        .unwrap();
    let identity = VerifiedIdentity {
        issuer: "https://id.example.com".into(),
        subject: "alices-subject".into(),
        preferred_username: None,
        name: None,
        verified_email: None,
    };
    assert!(
        lab.host
            .link(&lab.alice, &identity, &revision)
            .await
            .unwrap()
    );
    lab
}

#[tokio::test]
async fn external_sign_in_errors_are_tied_to_the_fields() {
    let lab = linked_lab().await;
    let mut b = lab.browser();
    b.login("login?next=account", "alice", PASSWORD).await;
    let page = b.get("account/identities").await;
    let csrf = csrf_for(&page, "account/identities");
    let unlink = async |b: &mut Browser<'_>, subject: &str, password: &str| {
        b.post(
            "account/identities",
            &[
                ("csrf", &csrf),
                ("action", "unlink"),
                ("issuer", "https://id.example.com"),
                ("subject", subject),
                ("current", password),
            ],
        )
        .await
    };

    // a wrong password: tied to the password of the form that disconnects that account
    let r = unlink(&mut b, "alices-subject", "not the password").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "External sign-in");
    assert_labelled(&r);
    assert!(r.body.contains("That password is not right."));
    assert_tied_to_error(&r, "unlink-0-current", true);
    assert_untouched_by_error(&r, "link-sso-current");
    assert_eq!(focused(&r), ["unlink-0-current"]);
    assert!(!r.body.contains("not the password"));

    // an account that is not linked (or not alice's): an error about the page, which says
    // nothing of whose it is
    let r = unlink(&mut b, "someone-elses-subject", PASSWORD).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "External sign-in");
    assert!(r.body.contains("could not be disconnected"), "{}", r.body);
    assert!(!r.body.contains("someone-elses-subject"));
    assert_untouched_by_error(&r, "unlink-0-current");
    assert!(r.body.contains("alices-subject"));

    // a wrong password when linking another: tied to that provider's form
    let page = b.get("account/identities").await;
    let start = csrf_for(&page, "oidc/sso/start");
    let r = b
        .post(
            "oidc/sso/start",
            &[
                ("csrf", &start),
                ("action", "link"),
                ("next", "account:identities"),
                ("current", "not the password"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "External sign-in");
    assert_tied_to_error(&r, "link-sso-current", true);
    assert_untouched_by_error(&r, "unlink-0-current");
    assert_eq!(focused(&r), ["link-sso-current"]);
    assert!(!b.cookies.contains_key("__Host-lithostroton-oidc"));

    // forms that had expired go back to the page
    let r = unlink(&mut b, "alices-subject", PASSWORD).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    for (path, fields) in [
        (
            "account/identities",
            vec![("csrf", "expired"), ("action", "unlink")],
        ),
        (
            "oidc/sso/start",
            vec![("csrf", "expired"), ("action", "link")],
        ),
    ] {
        let r = b.post(path, &fields).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}: {}", r.body);
        assert_back_link(&r, &format!("{PREFIX}/account/identities"));
    }
    // a sign-in form goes back to the sign-in page of the same request
    let r = b
        .post(
            "oidc/sso/start",
            &[
                ("csrf", "expired"),
                ("action", "login"),
                ("next", "authorize:some-request"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(&r, &format!("{PREFIX}/login?next=authorize:some-request"));
}

#[tokio::test]
async fn too_many_external_sign_ins_lead_back_to_their_page() {
    let lab = Lab::with_host(
        |c| {
            c.rate_limits = RateLimits::unlimited();
            c.rate_limits.authorize_per_address = RateLimit::new(1, 60 * MINUTE);
            c.oidc_providers.push(OidcProvider::new(
                "sso",
                "Example SSO",
                "https://id.example.com",
                "client",
                None,
            ));
        },
        |host| host.enable_external_identities(),
    )
    .await;
    let mut b = lab.browser();
    // an authorization request takes the one request of the limit
    b.get("oauth2/authorize").await;
    let page = b.get("login?next=authorize:some-request").await;
    let r = b
        .post(
            "oidc/sso/start",
            &[
                ("csrf", &csrf_for(&page, "oidc/sso/start")),
                ("action", "login"),
                ("next", "authorize:some-request"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_document(&r, "Too many requests");
    assert_back_link(&r, &format!("{PREFIX}/login?next=authorize:some-request"));

    b.login("login?next=account:identities", "alice", PASSWORD)
        .await;
    let page = b.get("account/identities").await;
    let r = b
        .post(
            "oidc/sso/start",
            &[
                ("csrf", &csrf_for(&page, "oidc/sso/start")),
                ("action", "link"),
                ("next", "account:identities"),
                ("current", PASSWORD),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS, "{}", r.body);
    assert_document(&r, "External sign-in");
    assert!(r.body.contains("Wait a minute"), "{}", r.body);
    assert!(
        r.body
            .contains("<p class=\"alert\" role=\"alert\" id=\"error\">")
    );
    assert_untouched_by_error(&r, "link-sso-current");
}

#[tokio::test]
async fn expired_forms_lead_back_to_their_page() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    b.login("login?next=account", "alice", PASSWORD).await;
    for (path, back) in [
        ("account/profile", "account/profile"),
        ("account/sign-out", "account/sessions"),
        ("account/password", "account/password"),
        ("account/cross-signing", "account/cross-signing"),
        ("account/deactivate", "account/deactivate"),
        ("link", "link"),
    ] {
        let r = b
            .post(path, &[("csrf", "expired"), ("code", "BBBBBBBB")])
            .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{path}: {}", r.body);
        assert_document(&r, "The form was not accepted");
        assert_back_link(&r, &format!("{PREFIX}/{back}"));
    }
    // a device's code from the form is not put in the link: the form may be another site's
    let r = b
        .post("link", &[("csrf", "expired"), ("code", "BBBBBBBB")])
        .await;
    assert!(!r.body.contains("BBBB"), "{}", r.body);
    // signing out goes back to the page it was on
    let r = b
        .post("logout", &[("csrf", "expired"), ("next", "account:email")])
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(&r, &format!("{PREFIX}/account/email"));
    // consent goes back to the application's request, which is only ever a reference
    let r = b
        .post(
            "consent",
            &[
                ("csrf", "expired"),
                ("req", "some-request"),
                ("action", "allow"),
            ],
        )
        .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_back_link(&r, &format!("{PREFIX}/consent?req=some-request"));
    for odd in ["https://evil.example/", "//evil.example", "../account"] {
        let r = b
            .post("consent", &[("csrf", "expired"), ("req", odd)])
            .await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{odd}: {}", r.body);
        assert!(links(&r).is_empty(), "{odd}: {}", r.body);
    }
}

#[tokio::test]
async fn closed_registration_points_to_sign_in_for_the_same_request() {
    let lab = Lab::new().await;
    let mut b = lab.browser();
    b.get("login").await;
    let r = b
        .post(
            "register",
            &[("next", "authorize:some-request"), ("username", "bob")],
        )
        .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert_document(&r, "Registration is closed");
    assert_back_link(&r, &format!("{PREFIX}/login?next=authorize:some-request"));
}

#[tokio::test]
async fn device_answer_errors_come_back_on_the_code_page() {
    let lab = Lab::new().await;
    let mut b = lab.browser();
    b.login("login?next=account", "alice", PASSWORD).await;
    let page = b.get("link?code=BBBBBBBB").await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    let client_id = lab.register_web().await;
    let d = lab
        .post_form(
            "oauth2/device",
            &[("client_id", &client_id), ("scope", &scope("D"))],
        )
        .await
        .json();
    let consent = b
        .get(d["verification_uri_complete"].as_str().unwrap())
        .await;
    assert_eq!(consent.status, StatusCode::OK, "{}", consent.body);
    let csrf = csrf_for(&consent, "link");
    // a code that waits for no answer (expired, or answered in another tab)
    let r = b
        .post(
            "link",
            &[("csrf", &csrf), ("code", "BBBBBBBB"), ("action", "allow")],
        )
        .await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    assert_document(&r, "Sign in a device");
    assert!(r.body.contains("Start signing in again on your device"));
    assert_tied_to_error(&r, "code", true);
    assert_eq!(field(&r, "code")["value"], "BBBB-BBBB");
    assert_eq!(focused(&r), ["code"]);
}

#[tokio::test]
async fn dead_ends_say_what_to_do() {
    let lab = full_lab().await;
    let mut b = lab.browser();
    let r = b.get("oauth2/authorize?response_type=code").await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    assert_document(&r, "This sign-in request is not valid");
    assert!(
        r.body
            .contains("Go back to the application and start signing in again."),
        "{}",
        r.body
    );
    assert!(links(&r).is_empty(), "{}", r.body);
    let r = b.get("consent?req=gone").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    assert!(r.body.contains("Go back to the application"), "{}", r.body);
    let r = b.get("no/such/page").await;
    assert_eq!(r.status, StatusCode::NOT_FOUND, "{}", r.body);
    assert!(r.body.contains("Check the address"), "{}", r.body);
}
