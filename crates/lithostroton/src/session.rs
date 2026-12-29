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
    /// The [`User::credential_version`] of the sign-in. `None` in what an older version stored
    /// for some hosts: those sessions are over.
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

/// The browser's session, if it has a live one whose user may still sign in with the
/// credentials it began with. Any other session is ended.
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
    match state.host.user(&read.value.user_id).await? {
        Some(user) if read.value.credential_version.as_ref() == Some(&user.credential_version) => {
            Ok(Some(Current {
                session: read.value,
                user,
            }))
        }
        _ => {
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

/// Starts a session for an authenticated user, with the account's generation of now, and
/// returns its cookie. A new ID each time: a session ID set before sign-in is never promoted
/// (no session fixation).
pub(crate) async fn start(
    state: &AppState,
    user: &User,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    let generation = generation(state, &user.user_id).await?;
    save(state, &new(state, user, generation, authenticated_for)).await
}

/// Starts the first session of an account that was just created.
pub(crate) async fn start_registered(
    state: &AppState,
    user: &User,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    let generation = generation(state, &user.user_id).await?;
    let mut session = new(state, user, generation, authenticated_for);
    session.registered = true;
    save(state, &session).await
}

/// Starts a session after a password check, with the generation read before that check, so
/// that a password change that lands between the check and this session revokes this session
/// too.
pub(crate) async fn start_checked(
    state: &AppState,
    user: &User,
    generation: Option<String>,
    authenticated_for: Option<&str>,
) -> Result<HeaderValue, OAuthError> {
    save(state, &new(state, user, generation, authenticated_for)).await
}

fn new(
    state: &AppState,
    user: &User,
    generation: Option<String>,
    authenticated_for: Option<&str>,
) -> BrowserSession {
    BrowserSession {
        user_id: user.user_id.clone(),
        authenticated_for: authenticated_for.map(str::to_owned),
        authenticated_at: state.unix(),
        generation,
        credential_version: Some(user.credential_version.clone()),
        registered: false,
    }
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

/// Revokes earlier sessions and issues a new cookie for the current browser, or the one that
/// removes it if the user may not sign in any more.
pub(crate) async fn restart_all(
    state: &AppState,
    headers: &HeaderMap,
    user_id: &str,
) -> Result<HeaderValue, OAuthError> {
    invalidate_all(state, user_id).await?;
    if let Some(id) = cookie(headers, SESSION_COOKIE) {
        state.store.delete(KIND, &crypto::secret_key(&id)).await?;
    }
    match state.host.user(user_id).await? {
        Some(user) => start(state, &user, None).await,
        None => Ok(set_cookie(state, SESSION_COOKIE, "", Some(0))),
    }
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
    fn sessions_of_older_versions_decode() {
        let session: BrowserSession =
            serde_json::from_str(r#"{"user_id":"@alice:example.org","authenticated_at":5}"#)
                .unwrap();
        // which ends it when it is used: it does not say with which password it began
        assert!(session.credential_version.is_none());
        assert!(session.valid_in(None));
        assert!(session.valid_in(Some(&Epoch::Before(5))));
        assert!(!session.valid_in(Some(&Epoch::Before(6))));
        assert!(!session.valid_in(Some(&Epoch::Generation("new".into()))));
    }
}
