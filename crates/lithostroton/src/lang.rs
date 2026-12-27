//! The language of the pages: English, or a translation the browser asks for
//! (`Accept-Language`).
//!
//! The pages are written in English, in the code. [`t!`] looks a text up in the translation
//! of the request's language and fills in its `{names}`; a text without a translation stays
//! English. To add a language, add its table beside [`nl`], and its line in [`Lang`].

use axum::{extract::Request, middleware::Next, response::Response};
use http::{HeaderMap, HeaderValue, header};

mod nl;

/// The languages the pages are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lang {
    En,
    Nl,
}

tokio::task_local! {
    /// The language of the request being answered.
    static LANG: Lang;
}

impl Lang {
    /// The language of the request being answered, English outside one.
    pub fn current() -> Lang {
        LANG.try_with(|l| *l).unwrap_or(Lang::En)
    }

    /// The language tag (BCP 47), for `<html lang>`.
    pub fn tag(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Nl => "nl",
        }
    }

    /// The translated texts, each after its English.
    fn texts(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Lang::En => &[],
            Lang::Nl => nl::TEXTS,
        }
    }

    /// The language of a range of `Accept-Language`, by its primary subtag: `nl-BE` is Dutch.
    fn of_range(range: &str) -> Option<Lang> {
        let primary = range.split('-').next()?;
        [Lang::En, Lang::Nl]
            .into_iter()
            .find(|l| l.tag().eq_ignore_ascii_case(primary))
    }

    /// The language to answer a request in (RFC 9110 section 12.5.4): of those the pages are
    /// in, the one the user prefers, the first of equals. English if there is none.
    fn accepted(headers: &HeaderMap) -> Lang {
        let mut best = (0, Lang::En);
        for range in headers
            .get_all(header::ACCEPT_LANGUAGE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
        {
            let mut parts = range.split(';').map(str::trim);
            let lang = parts.next().and_then(Lang::of_range);
            let weight = parts
                .find_map(|p| p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")))
                .map_or(1000, thousandths);
            if let Some(lang) = lang
                && weight > best.0
            {
                best = (weight, lang);
            }
        }
        best.1
    }
}

/// A weight of `Accept-Language` in thousandths; 0, "not acceptable", for what is none.
fn thousandths(weight: &str) -> u16 {
    match weight.trim().parse::<f32>() {
        Ok(q) if (0.0..=1.0).contains(&q) => (q * 1000.0) as u16,
        _ => 0,
    }
}

/// The language tag (BCP 47) of the page that is being answered, such as `en` or `nl`.
///
/// The pages show some words of the homeserver's own: the reasons of
/// [`HostError::Refused`](crate::HostError::Refused) and
/// [`Availability::Invalid`](crate::Availability::Invalid), and the mail it sends. A
/// [`Host`](crate::Host) that calls this while it answers one of its methods can give them in
/// the language of the page. Outside a request to Lithostroton, and in a task spawned from
/// one, it is `en`.
pub fn page_language() -> &'static str {
    Lang::current().tag()
}

/// Answers a request in the language its browser asks for.
pub(crate) async fn language(req: Request, next: Next) -> Response {
    let lang = Lang::accepted(req.headers());
    let mut resp = LANG.scope(lang, next.run(req)).await;
    let h = resp.headers_mut();
    let html = h
        .get(header::CONTENT_TYPE)
        .is_some_and(|t| t.as_bytes().starts_with(b"text/html"));
    if html {
        h.insert(
            header::CONTENT_LANGUAGE,
            HeaderValue::from_static(lang.tag()),
        );
        h.append(header::VARY, HeaderValue::from_static("accept-language"));
    }
    resp
}

/// The translation of `english`, by way of [`t!`].
pub(crate) fn text(english: &'static str) -> &'static str {
    Lang::current()
        .texts()
        .iter()
        .find(|(key, _)| *key == english)
        .map_or(english, |(_, translated)| translated)
}

/// The translation of `english` with its `{names}` filled in, by way of [`t!`]. In one pass:
/// a value that looks like a name stays as it is.
pub(crate) fn filled(english: &'static str, values: &[(&str, &str)]) -> String {
    let mut rest = text(english);
    let mut out = String::with_capacity(rest.len() + 32);
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        let (name, after) = after.split_once('}').unwrap_or((after, ""));
        if let Some((_, value)) = values.iter().find(|(n, _)| *n == name) {
            out.push_str(value);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

/// A text of the pages in the language of the request: `t!("Sign in")`, or with values for
/// its `{names}`, `t!("Sign in to {server}", server = name)`.
///
/// The text goes in the page as it is, and so do the values: escape a value ([`esc`]) that
/// goes in HTML here, unless the whole text is escaped later, as the messages of errors are.
///
/// [`esc`]: crate::pages::esc
macro_rules! t {
    ($english:literal $(,)?) => {
        $crate::lang::text($english)
    };
    ($english:literal, $($name:ident = $value:expr),+ $(,)?) => {
        $crate::lang::filled($english, &[$((stringify!($name), &$value as &str)),+])
    };
}
pub(crate) use t;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use std::collections::{BTreeSet, HashSet};

    use super::*;

    fn accepted(value: &str) -> Lang {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_LANGUAGE, value.parse().unwrap());
        Lang::accepted(&h)
    }

    #[test]
    fn the_preferred_language_that_there_is() {
        for dutch in [
            "nl",
            "NL-nl",
            "nl-BE,nl;q=0.9,en;q=0.8",
            "de, en;q=0.7, nl;q=0.8",
            "fr;q=1.0,nl;q=0.1",
            "en;q=0, nl;q=0.001",
        ] {
            assert_eq!(accepted(dutch), Lang::Nl, "{dutch}");
        }
        for english in [
            "",
            "en-US,en;q=0.9,nl;q=0.8",
            "en,nl",
            "de",
            "*",
            "nl;q=0",
            "nl;q=2",
            "nl;q=x",
            "nld",
            ";;,,q=1",
        ] {
            assert_eq!(accepted(english), Lang::En, "{english}");
        }
        assert_eq!(Lang::accepted(&HeaderMap::new()), Lang::En);
    }

    #[test]
    fn a_text_is_english_outside_a_request() {
        assert_eq!(t!("Sign in"), "Sign in");
        assert_eq!(page_language(), "en");
        LANG.sync_scope(Lang::Nl, || {
            assert_eq!(t!("Sign in"), "Aanmelden");
            assert_eq!(page_language(), "nl");
        });
    }

    #[test]
    fn values_are_filled_in_once() {
        let server = "{user}".to_owned();
        assert_eq!(
            t!("{server} or {user}, {server}", server = server, user = "{x"),
            "{user} or {x, {user}"
        );
    }

    /// The English texts given to `t!` in the code, without those of tests.
    fn texts_in_code() -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for entry in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src")).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "rs") || path.ends_with("lang.rs") {
                continue;
            }
            let code = std::fs::read_to_string(&path).unwrap();
            let code = code.split("\n#[cfg(test)]").next().unwrap();
            for (at, call) in code.match_indices("t!(") {
                // not the end of `format!(`
                if code[..at].ends_with(|c: char| c.is_alphanumeric() || c == '_') {
                    continue;
                }
                let literal = code[at + call.len()..].trim_start();
                let literal = literal.strip_prefix('"').unwrap();
                found.insert(unescaped(literal));
            }
        }
        found
    }

    /// The value of a string literal, from after its opening quote.
    fn unescaped(literal: &str) -> String {
        let mut out = String::new();
        let mut chars = literal.chars().peekable();
        loop {
            match chars.next().unwrap() {
                '"' => return out,
                '\\' => match chars.next().unwrap() {
                    '\n' => while chars.next_if(|c| c.is_whitespace()).is_some() {},
                    'n' => out.push('\n'),
                    c @ ('"' | '\\') => out.push(c),
                    c => panic!("\\{c} in a text"),
                },
                c => out.push(c),
            }
        }
    }

    /// The `{names}` and the tags of a text: a translation has the same.
    fn parts(text: &str) -> Vec<&str> {
        let mut parts: Vec<&str> = [('{', '}'), ('<', '>')]
            .into_iter()
            .flat_map(|(open, close)| {
                text.match_indices(open)
                    .map(move |(i, _)| &text[i..=i + text[i..].find(close).unwrap()])
            })
            .collect();
        parts.sort_unstable();
        parts
    }

    #[test]
    fn every_text_is_translated() {
        let used = texts_in_code();
        assert!(used.len() > 150, "{}", used.len());
        for lang in [Lang::Nl] {
            let mut seen = HashSet::new();
            for (english, translated) in lang.texts() {
                assert!(seen.insert(*english), "twice in {lang:?}: {english}");
                assert!(used.contains(*english), "not used: {english}");
                assert_eq!(parts(english), parts(translated), "{english}");
                assert!(!translated.trim().is_empty(), "{english}");
            }
            let missing: Vec<_> = used.iter().filter(|u| !seen.contains(u.as_str())).collect();
            assert!(missing.is_empty(), "not in {lang:?}: {missing:#?}");
        }
    }
}
