//! Browser sessions: a browser that signed in on Lithostroton's pages. The cookie holds a
//! random ID; the store holds its digest.

use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::{
    crypto,
    error::OAuthError,
    host::User,
    http_util::{SESSION_COOKIE, cookie, set_cookie},
    state::AppState,
};

const KIND: &str = "browser_session";
/// Per-user revocation marker, shared by every server using the store.
const KIND_EPOCH: &str = "browser_epoch";

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum Epoch {
    /// Representation written by older versions.
    Before(u64),
    Generation(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct BrowserSession {
    pub user_id: String,
    /// The authorization request for which the user explicitly reauthenticated.
    #[serde(default)]
    pub authenticated_for: Option<String>,
    /// When this browser completed sign-in (Unix seconds).
    pub authenticated_at: u64,
    #[serde(default)]
    pub(crate) generation: Option<String>,
    #[serde(default)]
    pub(crate) credential_version: Option<String>,
    /// The session began with the registration of the account.
    #[serde(default)]
    pub(crate) registered: bool,
}

impl BrowserSession {
    /// Whether the account was created for this authorization request: its consent page is the
    /// first the user sees after the registration form.
    pub fn registered_for(&self, request: &str) -> bool {
        self.registered && self.authenticated_for.as_deref() == Some(request)
    }

    fn valid_in(&self, epoch: Option<&Epoch>) -> bool {
        match epoch {
            None => self.generation.is_none(),
            Some(Epoch::Before(t)) => self.generation.is_none() && self.authenticated_at >= *t,
            Some(Epoch::Generation(id)) => self.generation.as_ref() == Some(id),
        }
    }
}

/// The signed-in browser: its session and the user, who still may sign in.
pub(crate) struct Current {
    pub session: BrowserSession,
    pub user: User,
}

/// The browser's session, if it has a live one whose user may still sign in. A session of a
/// user who may no longer sign in is ended.
pub(crate) async fn current(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<Current>, OAuthError> {
    let Some(id) = cookie(headers, SESSION_COOKIE).filter(|c| c.len() == 43) else {
        return Ok(None);
    };
    let key = crypto::secret_key(&id);
    let Some(read) = state.store.get::<BrowserSession>(KIND, &key).await? else {
        return Ok(None);
    };
    let epoch = read_epoch(state, &read.value.user_id).await?;
    if !read.value.valid_in(epoch.as_ref()) {
        state.store.delete(KIND, &key).await?;
        return Ok(None);
    }
    let version_ok = match state.host.account_email() {
        Some(mail) => {
            let version = mail.credential_version(&read.value.user_id).await?;
            version.is_some() && version == read.value.credential_version
        }
        None => read.value.credential_version.is_none(),
    };
    if !version_ok {
        state.store.delete(KIND, &key).await?;
        return Ok(None);
    }
    match state.host.user(&read.value.user_id).await? {
        Some(user) => Ok(Some(Current {
            session: read.value,
            user,
        })),
        None => {
            state.store.delete(KIND, &key).await?;
            Ok(None)
        }
    }
}

// A malformed revocation marker is a storage error. Only a genuinely absent marker
// may authorize a session created before the first revocation.
async fn read_epoch(state: &AppState, user_id: &str) -> Result<Option<Epoch>, OAuthError> {
    state
        .store
        .0
        .get(KIND_EPOCH, user_id)
        .await?
        .map(|raw| {
            serde_json::from_slice(&raw)
                .map_err(|_| OAuthError::server_error("a revocation marker does not decode"))
        })
        .transpose()
}

/// The generation copied from a browser to each grant it approves.
pub(crate) async fn generation(
    state: &AppState,
    user_id: &str,
) -> Result<Option<String>, OAuthError> {
    Ok(match read_epoch(state, user_id).await? {
        Some(Epoch::Generation(id)) => Some(id),
        _ => None,
    })
}

/// The user ID a sign-in name most likely stands for: its localpart, lowercased, on this
/// server, as hosts commonly normalise it. A guess, to read the account's generation before
/// its password is checked; the check tells whose password it was.
pub(crate) fn probable_user_id(state: &AppState, username: &str) -> String {
    format!(
        "@{}:{}",
        crate::login::username_key(username),
        state.config.server_name
    )
}

/// Starts a session for an authenticated user and returns its cookie. A new
/// ID each time: a session ID set before sign-in is never promoted (no session fixation).
pub(crate) async fn start(
    state: &AppState,
    user_id: &str,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    let session = new(state, user_id, authenticated_for).await?;
    save(state, &session).await
}

/// Starts the first session of an account that was just created.
pub(crate) async fn start_registered(
    state: &AppState,
    user_id: &str,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    let mut session = new(state, user_id, authenticated_for).await?;
    session.registered = true;
    save(state, &session).await
}

/// A session with the account's generation and credential version of now.
async fn new(
    state: &AppState,
    user_id: &str,
    authenticated_for: Option<&str>,
) -> Result<BrowserSession, OAuthError> {
    let credential_version = match state.host.account_email() {
        Some(mail) => mail.credential_version(user_id).await?,
        None => None,
    };
    Ok(BrowserSession {
        user_id: user_id.to_owned(),
        authenticated_for: authenticated_for.map(str::to_owned),
        authenticated_at: state.unix(),
        generation: generation(state, user_id).await?,
        credential_version,
        registered: false,
    })
}

/// Starts a session with the generation and credential version of its sign-in. A password
/// sign-in reads the generation before the password check, so that a password change that
/// lands between the check and this session revokes this session too.
pub(crate) async fn start_versioned(
    state: &AppState,
    user_id: &str,
    generation: Option<String>,
    credential_version: Option<String>,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    let session = BrowserSession {
        user_id: user_id.to_owned(),
        authenticated_for: authenticated_for.map(str::to_owned),
        authenticated_at: state.unix(),
        generation,
        credential_version,
        registered: false,
    };
    save(state, &session).await
}

async fn save(state: &AppState, session: &BrowserSession) -> Result<HeaderValue, OAuthError> {
    let ttl = state.config.lifetimes.browser_session;
    loop {
        let id = crypto::random_secret();
        if state
            .store
            .insert(
                KIND,
                &crypto::secret_key(&id),
                session,
                Some(state.now() + ttl),
            )
            .await?
        {
            return Ok(set_cookie(state, SESSION_COOKIE, &id, Some(ttl.as_secs())));
        }
    }
}

/// Revokes all previous browser sessions, including those created in this clock tick.
/// Keep the generation across restarts and changes to the configured session lifetime.
pub(crate) async fn invalidate_all(state: &AppState, user_id: &str) -> Result<(), OAuthError> {
    let epoch = Epoch::Generation(crypto::random_secret());
    loop {
        let written = match state.store.0.get(KIND_EPOCH, user_id).await? {
            Some(old) => {
                state
                    .store
                    .replace(KIND_EPOCH, user_id, &old, &epoch, None)
                    .await?
            }
            None => {
                state
                    .store
                    .insert(KIND_EPOCH, user_id, &epoch, None)
                    .await?
            }
        };
        if written {
            return Ok(());
        }
    }
}

/// Revokes earlier sessions and issues a new cookie for the current browser.
pub(crate) async fn restart_all(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<HeaderValue, OAuthError> {
    invalidate_all(state, user_id).await?;
    if let Some(id) = cookie(headers, SESSION_COOKIE) {
        state.store.delete(KIND, &crypto::secret_key(&id)).await?;
    }
    start(state, user_id, None).await
}

/// Ends the browser's session, if any, and returns the cookie that removes it.
pub(crate) async fn end(state: &AppState, headers: &HeaderMap) -> Result<HeaderValue, OAuthError> {
    if let Some(id) = cookie(headers, SESSION_COOKIE) {
        state.store.delete(KIND, &crypto::secret_key(&id)).await?;
    }
    Ok(set_cookie(state, SESSION_COOKIE, "", Some(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_sessions_survive_upgrade_until_revoked() {
        let session: BrowserSession =
            serde_json::from_str(r#"{"user_id":"@alice:example.org","authenticated_at":5}"#)
                .unwrap();
        assert!(session.valid_in(None));
        assert!(session.valid_in(Some(&Epoch::Before(5))));
        assert!(!session.valid_in(Some(&Epoch::Before(6))));
        assert!(!session.valid_in(Some(&Epoch::Generation("new".into()))));
    }
}
