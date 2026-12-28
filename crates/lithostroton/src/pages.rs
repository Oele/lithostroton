//! The HTML pages: plain, accessible, without scripts. Everything that comes from outside
//! (client metadata, user input, user IDs) goes through [`esc`].

use axum::response::{IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};

use crate::{
    client::Client,
    http_util::page_csp,
    lang::{Lang, t},
    login::Next,
    state::AppState,
};

/// Escapes text for HTML element content and quoted attribute values.
pub(crate) fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A page to send.
pub(crate) struct Page {
    pub status: StatusCode,
    pub title: String,
    pub body: String,
    /// The page's form answers with a redirect to a client (no `form-action 'self'`).
    pub forms_redirect_out: bool,
    /// The page's URL holds a secret, such as an authorization code: the page loads no
    /// stylesheet and sends no referrer, so that the URL goes nowhere else.
    pub url_holds_secret: bool,
    pub cookies: Vec<HeaderValue>,
}

impl Page {
    pub fn new(title: impl Into<String>, body: String) -> Page {
        Page {
            status: StatusCode::OK,
            title: title.into(),
            body,
            forms_redirect_out: false,
            url_holds_secret: false,
            cookies: Vec::new(),
        }
    }

    pub fn status(mut self, status: StatusCode) -> Page {
        self.status = status;
        self
    }

    pub fn cookie(mut self, c: Option<HeaderValue>) -> Page {
        self.cookies.extend(c);
        self
    }

    pub fn render(self, state: &AppState) -> Response {
        // A page that answers with an error says so first in its title, which a screen reader
        // reads when the page loads.
        let failed = self.status.is_client_error() || self.status.is_server_error();
        let (referrer, stylesheet) = if self.url_holds_secret {
            ("no-referrer", String::new())
        } else {
            (
                crate::http_util::REFERRER_POLICY,
                format!(
                    "<link rel=\"stylesheet\" href=\"{}\">\n",
                    esc(&state.path("assets/style.css"))
                ),
            )
        };
        let html = format!(
            "<!doctype html>\n<html lang=\"{lang}\">\n<head>\n<meta charset=\"utf-8\">\n\
             <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
             <meta name=\"referrer\" content=\"{referrer}\">\n\
             <title>{error}{title} · {server}</title>\n\
             {stylesheet}</head>\n<body>\n\
             <header><p class=\"server\">{server}</p></header>\n\
             <main>\n<h1>{title}</h1>\n{body}\n</main>\n</body>\n</html>\n",
            lang = Lang::current().tag(),
            error = if failed { t!("Error: ") } else { "" },
            title = esc(&self.title),
            server = esc(&state.config.server_name),
            body = self.body,
        );
        let mut resp = (self.status, html).into_response();
        let h = resp.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        );
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            page_csp(self.forms_redirect_out),
        );
        for c in self.cookies {
            h.append(header::SET_COOKIE, c);
        }
        resp
    }
}

/// A link back to where the user can try again. It always leads to a path of Lithostroton's
/// own, made from a fixed path or a [`Next`] (a checked reference to a request or page), never
/// from a URL in the request: it cannot be made to lead anywhere else.
#[derive(Clone)]
pub(crate) struct Back {
    href: String,
    label: &'static str,
}

impl Back {
    /// A fixed path below the issuer, such as `recover`.
    pub fn path(state: &AppState, path: &'static str, label: &'static str) -> Back {
        Back {
            href: state.path(path),
            label,
        }
    }

    /// The page `next` leads to.
    pub fn to(state: &AppState, next: &Next, label: &'static str) -> Back {
        Back {
            href: next.path(state),
            label,
        }
    }

    /// The sign-in page that comes back to `next`, such as an authorization request.
    pub fn login(state: &AppState, next: &Next, label: &'static str) -> Back {
        Back {
            href: next.login_path(state),
            label,
        }
    }

    /// The registration page that comes back to `next`.
    pub fn register(state: &AppState, next: &Next, label: &'static str) -> Back {
        Back {
            href: next.register_path(state),
            label,
        }
    }

    fn html(&self) -> String {
        format!(
            "<p><a href=\"{}\">{}</a></p>\n",
            esc(&self.href),
            esc(self.label)
        )
    }
}

/// The page of something that went wrong: the message, and the link back if there is one.
pub(crate) fn error_page(title: &str, message: &str, back: Option<Back>) -> Page {
    Page::new(
        title,
        format!(
            "<p role=\"alert\">{}</p>\n{}",
            esc(message),
            back.map(|b| b.html()).unwrap_or_default()
        ),
    )
}

/// A page that says something went wrong, with nowhere to go: for what has no page to go back
/// to, such as an application's request that is not valid. The message says what to do.
pub(crate) fn error(state: &AppState, status: StatusCode, title: &str, message: &str) -> Response {
    error_page(title, message, None)
        .status(status)
        .render(state)
}

/// A page that says something went wrong, with a link back to where the user can try again.
pub(crate) fn error_back(
    state: &AppState,
    status: StatusCode,
    title: &str,
    message: &str,
    back: Back,
) -> Response {
    error_page(title, message, Some(back))
        .status(status)
        .render(state)
}

/// The page of a path with nothing behind it, or of a feature this server does not offer.
pub(crate) fn not_found(state: &AppState) -> Response {
    error(
        state,
        StatusCode::NOT_FOUND,
        t!("Not found"),
        t!(
            "There is nothing at this address. Check the address, or go back to the page or \
             application you came from."
        ),
    )
}

/// A hidden form field.
pub(crate) fn hidden(name: &str, value: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
        esc(name),
        esc(value)
    )
}

/// The ID of the alert paragraph, which the fields it is about point at.
const ALERT_ID: &str = "error";

/// An alert paragraph, if there is something to say.
pub(crate) fn alert(message: Option<&str>) -> String {
    message
        .map(|m| {
            format!(
                "<p class=\"alert\" role=\"alert\" id=\"{ALERT_ID}\">{}</p>\n",
                esc(m)
            )
        })
        .unwrap_or_default()
}

/// What was wrong with a form the user sent, shown above the form again: the message, and the
/// IDs of the fields it is about (none when it is about the whole form, such as an expired
/// form or a rate limit).
#[derive(Clone, Copy, Debug)]
pub(crate) struct FormError<'a> {
    pub message: &'a str,
    pub fields: &'a [&'a str],
}

impl<'a> FormError<'a> {
    /// An error about the whole form.
    pub fn form(message: &'a str) -> FormError<'a> {
        FormError {
            message,
            fields: &[],
        }
    }

    /// An error about these fields.
    pub fn about(fields: &'a [&'a str], message: &'a str) -> FormError<'a> {
        FormError { message, fields }
    }
}

/// The alert paragraph of a form's error, if there is one.
pub(crate) fn form_alert(error: Option<FormError>) -> String {
    alert(error.map(|e| e.message))
}

/// The attributes that tie the field with ID `id` to its help text (the ID `help`) and to the
/// form's error, so that a screen reader reads them with the field: an error about the field
/// describes it and marks it invalid, and an error about the whole form describes the field the
/// page focuses. `focus` says whether the page focuses this field when it loads; after an
/// error about fields, the first of them is focused instead.
pub(crate) fn field(error: Option<FormError>, id: &str, help: Option<&str>, focus: bool) -> String {
    let about = error.is_some_and(|e| e.fields.contains(&id));
    let whole_form = error.is_some_and(|e| e.fields.is_empty());
    let described: Vec<&str> = (about || (whole_form && focus))
        .then_some(ALERT_ID)
        .into_iter()
        .chain(help)
        .collect();
    let mut attrs = String::new();
    if !described.is_empty() {
        attrs.push_str(&format!(" aria-describedby=\"{}\"", described.join(" ")));
    }
    if about {
        attrs.push_str(" aria-invalid=\"true\"");
    }
    let autofocus = match error {
        Some(e) if !e.fields.is_empty() => e.fields.first() == Some(&id),
        _ => focus,
    };
    if autofocus {
        attrs.push_str(" autofocus");
    }
    attrs
}

/// What the user is told about a client: what it says of itself, marked as such, with what the
/// user can do about it.
pub(crate) fn client_card(client: &Client, redirect_uri: Option<&str>) -> String {
    let m = &client.metadata;
    let name = m
        .shown_name()
        .unwrap_or_else(|| t!("An app without a name").to_owned());
    let mut rows = format!(
        "<dt>{}</dt><dd><span class=\"uri\">{}</span></dd>\n",
        t!("Website"),
        esc(&m.shown_website())
    );
    if let Some(uri) = redirect_uri {
        rows.push_str(&format!(
            "<dt>{}</dt><dd><span class=\"uri\">{}</span></dd>\n",
            t!("Returns to"),
            esc(&redirect_target(uri))
        ));
    }
    let mut links = Vec::new();
    if let Some(tos) = &m.tos_uri {
        links.push(format!(
            "<a href=\"{}\" rel=\"noopener noreferrer\" target=\"_blank\">{}</a>",
            esc(tos),
            t!("Terms of service")
        ));
    }
    if let Some(policy) = &m.policy_uri {
        links.push(format!(
            "<a href=\"{}\" rel=\"noopener noreferrer\" target=\"_blank\">{}</a>",
            esc(policy),
            t!("Privacy policy")
        ));
    }
    if !links.is_empty() {
        rows.push_str(&format!(
            "<dt>{}</dt><dd>{}</dd>\n",
            t!("The app's documents"),
            links.join(" · ")
        ));
    }
    format!(
        "<section class=\"client\" aria-labelledby=\"client-name\">\n\
         <h2 id=\"client-name\">{name}</h2>\n<dl>\n{rows}</dl>\n\
         <p class=\"note\">{note}</p>\n</section>\n",
        name = esc(&name),
        note = t!(
            "The name and website are what the app says about itself. Check that this is the \
             app you want to use."
        ),
    )
}

/// A client in a sentence: the name it gives itself, apart from what is known of where the user
/// goes back to. An app's own scheme belongs to its website, so that is what is shown for it.
pub(crate) fn client_in_text(client: &Client, redirect_uri: &str) -> String {
    let web = url::Url::parse(redirect_uri).is_ok_and(|u| matches!(u.scheme(), "https" | "http"));
    let place = if web {
        redirect_target(redirect_uri)
    } else {
        client.metadata.shown_website()
    };
    let place = format!("<span class=\"uri\">{}</span>", esc(&place));
    match client.metadata.shown_name() {
        // isolated, so that a name written from right to left does not reorder what follows
        Some(name) => format!("<strong><bdi>{}</bdi></strong> ({place})", esc(&name)),
        None => place,
    }
}

/// Where a redirect URI leads, for people: the host of an http(s) URI, the scheme of an app's.
fn redirect_target(uri: &str) -> String {
    match url::Url::parse(uri) {
        Ok(u) if u.scheme() == "https" || u.scheme() == "http" => {
            let host = u.host_str().unwrap_or_default();
            if matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
                t!("an app on this device").to_owned()
            } else {
                host.to_owned()
            }
        }
        Ok(u) => t!("the app {scheme}:", scheme = u.scheme()),
        Err(_) => uri.to_owned(),
    }
}

/// The signed-in user with a way to sign out.
pub(crate) fn signed_in_as(user_id: &str, logout_action: &str, csrf: &str, next: &str) -> String {
    format!(
        "<form class=\"whoami\" method=\"post\" action=\"{action}\">\n\
         <p>{who} {csrf}{next}<button type=\"submit\" class=\"link\">{sign_out}</button></p>\n\
         </form>\n",
        action = esc(logout_action),
        who = t!(
            "Signed in as <strong class=\"uri\">{user}</strong>.",
            user = esc(user_id)
        ),
        sign_out = t!("Not you? Sign out"),
        csrf = hidden("csrf", csrf),
        next = hidden("next", next),
    )
}

pub(crate) const STYLE: &str = r#":root {
  color-scheme: light dark;
  --bg: #fbfaf7; --fg: #1d1d1b; --muted: #5d5b55; --line: #d9d5cb;
  --accent: #1f5f8b; --accent-fg: #ffffff; --alert: #9b1c1c; --card: #ffffff;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #161614; --fg: #ecebe6; --muted: #aaa79e; --line: #3a3934;
    --accent: #7fb6dc; --accent-fg: #0d1a24; --alert: #ff9b9b; --card: #1f1f1c;
  }
}
* { box-sizing: border-box; }
html { font-size: 100%; }
body {
  margin: 0; background: var(--bg); color: var(--fg);
  font: 1rem/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  overflow-wrap: anywhere;
}
header { border-bottom: 1px solid var(--line); padding: 0.75rem 1rem; }
header .server { margin: 0; color: var(--muted); font-weight: 600; }
main { max-width: 34rem; margin: 0 auto; padding: 1.5rem 1rem 3rem; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0.5rem 0 1rem; }
h2 { font-size: 1.2rem; margin: 0 0 0.5rem; }
form + h2 { margin-top: 2rem; }
a { color: var(--accent); }
.uri { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.client, .card {
  background: var(--card); border: 1px solid var(--line); border-radius: 0.5rem;
  padding: 1rem; margin: 0 0 1.25rem;
}
dl { margin: 0; }
dt { color: var(--muted); font-size: 0.9rem; }
dd { margin: 0 0 0.5rem; }
.note { color: var(--muted); font-size: 0.9rem; margin: 0.5rem 0 0; }
.alert { color: var(--alert); font-weight: 600; }
label { display: block; font-weight: 600; margin: 1rem 0 0.25rem; }
input[type=text], input[type=password], input[type=email], select {
  width: 100%; font: inherit; padding: 0.6rem 0.7rem;
  border: 1px solid var(--muted); border-radius: 0.35rem; background: var(--bg); color: var(--fg);
}
input[aria-invalid=true] { border-color: var(--alert); }
.code { font-family: ui-monospace, monospace; font-size: 1.5rem; letter-spacing: 0.15em; }
.actions { display: flex; flex-wrap: wrap; gap: 0.75rem; margin-top: 1.5rem; }
.actions form { margin: 0; }
button {
  font: inherit; font-weight: 600; padding: 0.6rem 1.2rem; border-radius: 0.35rem;
  border: 2px solid var(--accent); background: var(--accent); color: var(--accent-fg); cursor: pointer;
}
button.secondary { background: transparent; color: var(--accent); }
button.danger { background: transparent; color: var(--alert); border-color: var(--alert); }
button.link {
  background: none; border: none; padding: 0; color: var(--accent);
  text-decoration: underline; font-weight: 400;
}
:focus-visible { outline: 3px solid var(--accent); outline-offset: 2px; }
.whoami { margin: 0 0 1rem; color: var(--muted); }
.whoami p { margin: 0; }
table { width: 100%; border-collapse: collapse; }
th, td { text-align: left; padding: 0.5rem 0.25rem; border-bottom: 1px solid var(--line); vertical-align: top; }
nav ul { list-style: none; padding: 0; display: flex; flex-wrap: wrap; gap: 1rem; }
ul.plain { list-style: none; padding: 0; }
.check { margin: 1rem 0 0; }
.check label { display: inline; font-weight: 400; margin: 0; }
.check input { width: 1.1rem; height: 1.1rem; vertical-align: middle; }
.actions a { align-self: center; }
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaping() {
        assert_eq!(
            esc("<a href=\"x\">'&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&#39;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn redirect_targets() {
        assert_eq!(
            redirect_target("https://app.example.com/cb"),
            "app.example.com"
        );
        assert_eq!(
            redirect_target("http://127.0.0.1:5000/cb"),
            "an app on this device"
        );
        assert_eq!(
            redirect_target("com.example.app:/cb"),
            "the app com.example.app:"
        );
    }
}
