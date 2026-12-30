//! Browser sessions: a browser that signed in on Lithostroton's pages. The cookie holds a
//! random ID; the store holds its digest.
//!
//! People sign out of their app, not of these pages, and then take the browser to be signed
//! out too. So a browser session ends when a device of the account that it knew of is gone,
//! however that device signed in or out ([`current`]). And it lets another app in without a
//! new sign-in only beside an app it let in before ([`BrowserSession::may_allow`]). Without one
//! it lasts an hour.

use std::{
    collections::HashSet,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use http::{HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};

use crate::{
    crypto,
    error::OAuthError,
    host::User,
    http_util::{SESSION_COOKIE, cookie, set_cookie},
    login::Next,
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
    /// What the user signed in to answer, in whatever way: [`Next::question`].
    #[serde(default)]
    signed_in_for: Option<String>,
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
    /// The account's devices that this browser knows of: the session ends when one is gone.
    /// `None` in what an older version stored: those sessions are over.
    #[serde(default)]
    devices: Option<Vec<String>>,
    /// Those of them that are apps this browser let in, by a redirect back to the app: they run
    /// beside it. A device that was let in by its code is somewhere else.
    #[serde(default)]
    apps: Vec<String>,
}

/// A user's approval of an app or a device, kept until it gets its tokens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Approval {
    pub user_id: String,
    #[serde(default)]
    pub generation: Option<String>,
    #[serde(default)]
    pub credential_version: Option<String>,
    /// The key of the browser session beside which the app runs, if it does.
    #[serde(default)]
    pub browser: Option<String>,
}

impl BrowserSession {
    /// Whether the account was created for this authorization request: its consent page is the
    /// first the user sees after the registration form.
    pub fn registered_for(&self, request: &str) -> bool {
        self.registered && self.authenticated_for.as_deref() == Some(request)
    }

    /// Whether the user may let in an app or a device here without signing in again:
    /// `question` is what they signed in for ([`Next::question`]), or an app that this browser
    /// let in before is still signed in.
    pub fn may_allow(&self, question: &str) -> bool {
        self.has_app() || self.signed_in_for.as_deref() == Some(question)
    }

    /// Whether an app that this browser let in is still signed in.
    pub fn has_app(&self) -> bool {
        !self.apps.is_empty()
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
    /// The key of the session in the store.
    key: String,
}

impl Current {
    /// The approval of an app that runs beside this browser.
    pub fn approve_app(&self) -> Approval {
        Approval {
            browser: Some(self.key.clone()),
            ..self.approve_device()
        }
    }

    /// The approval of a device that showed a code.
    pub fn approve_device(&self) -> Approval {
        Approval {
            user_id: self.user.user_id.clone(),
            generation: self.session.generation.clone(),
            credential_version: self.session.credential_version.clone(),
            browser: None,
        }
    }
}

/// The browser's session, if it has a live one whose user may still sign in with the
/// credentials it began with, and has all the devices it knew of. Any other session is ended.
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
    let user = match state.host.user(&read.value.user_id).await? {
        Some(user) if read.value.credential_version.as_ref() == Some(&user.credential_version) => {
            user
        }
        _ => {
            state.store.delete(KIND, &key).await?;
            return Ok(None);
        }
    };
    let now = device_ids(state, &user.user_id).await?;
    let mut session = read.value;
    if !session.devices.as_deref().is_some_and(|k| all_in(k, &now)) {
        state.store.delete(KIND, &key).await?;
        return Ok(None);
    }
    if session.devices.as_ref().map(Vec::len) != Some(now.len()) {
        session.devices = Some(now);
        // if something else wrote it first, the next page sees to it
        replace(state, &key, &read.raw, &session).await?;
    }
    Ok(Some(Current { session, user, key }))
}

/// Whether each of `ids` is in `all`: an account can have thousands of devices.
fn all_in(ids: &[String], all: &[String]) -> bool {
    let all: HashSet<&String> = all.iter().collect();
    ids.iter().all(|id| all.contains(id))
}

/// The user's devices, without the dehydrated one: apps replace that one by themselves.
async fn device_ids(state: &AppState, user_id: &str) -> Result<Vec<String>, OAuthError> {
    let devices = state.host.devices(user_id).await?;
    Ok(devices
        .into_iter()
        .filter(|d| !d.dehydrated)
        .map(|d| d.device_id)
        .collect())
}

/// When a session ends by itself, counted from the sign-in.
fn ends(state: &AppState, session: &BrowserSession) -> SystemTime {
    let lifetimes = &state.config.lifetimes;
    let lifetime = if session.has_app() {
        lifetimes.browser_session
    } else {
        lifetimes
            .browser_session_without_app
            .min(lifetimes.browser_session)
    };
    UNIX_EPOCH + Duration::from_secs(session.authenticated_at) + lifetime
}

/// Writes a changed session over `old`; false if it is no longer `old`.
async fn replace(
    state: &AppState,
    key: &str,
    old: &[u8],
    session: &BrowserSession,
) -> Result<bool, OAuthError> {
    let ends = ends(state, session);
    Ok(state
        .store
        .replace(KIND, key, old, session, Some(ends))
        .await?)
}

/// Changes a session, if it is still there.
async fn change(
    state: &AppState,
    key: &str,
    change: impl Fn(&mut BrowserSession),
) -> Result<(), OAuthError> {
    while let Some(read) = state.store.get::<BrowserSession>(KIND, key).await? {
        let mut session = read.value;
        change(&mut session);
        if replace(state, key, &read.raw, &session).await? {
            break;
        }
    }
    Ok(())
}

/// The app that a browser session approved is signed in now, as `device_id`.
pub(crate) async fn let_in(state: &AppState, key: &str, device_id: &str) -> Result<(), OAuthError> {
    change(state, key, |session| {
        for list in [session.devices.get_or_insert_default(), &mut session.apps] {
            if !list.iter().any(|d| d == device_id) {
                list.push(device_id.to_owned());
            }
        }
    })
    .await
}

/// The user is about to sign out `device_id` on these pages: this browser stays signed in to
/// them when it is gone.
pub(crate) async fn sign_out_here(
    state: &AppState,
    current: &Current,
    device_id: &str,
) -> Result<(), OAuthError> {
    change(state, &current.key, |session| {
        for list in [session.devices.get_or_insert_default(), &mut session.apps] {
            list.retain(|d| d != device_id);
        }
    })
    .await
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

/// Starts a session for a user whom an identity provider signed in, with the account's
/// generation of now, and returns its cookie. `reauthenticated`: the provider was made to ask
/// the user. A new ID each time: a session ID set before sign-in is never promoted (no session
/// fixation).
pub(crate) async fn start(
    state: &AppState,
    user: &User,
    next: &Next,
    reauthenticated: bool,
) -> Result<HeaderValue, OAuthError> {
    let generation = generation(state, &user.user_id).await?;
    let mut session = new(state, user, generation, next).await?;
    if !reauthenticated {
        session.authenticated_for = None;
    }
    save(state, &session).await
}

/// Starts the first session of an account that was just created.
pub(crate) async fn start_registered(
    state: &AppState,
    user: &User,
    next: &Next,
) -> Result<HeaderValue, OAuthError> {
    let generation = generation(state, &user.user_id).await?;
    let mut session = new(state, user, generation, next).await?;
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
    next: &Next,
) -> Result<HeaderValue, OAuthError> {
    save(state, &new(state, user, generation, next).await?).await
}

/// The session of a user who signed in to go to `next`.
async fn new(
    state: &AppState,
    user: &User,
    generation: Option<String>,
    next: &Next,
) -> Result<BrowserSession, OAuthError> {
    Ok(BrowserSession {
        user_id: user.user_id.clone(),
        authenticated_for: next.authorization_request().map(str::to_owned),
        signed_in_for: next.question().map(str::to_owned),
        authenticated_at: state.unix(),
        generation,
        credential_version: Some(user.credential_version.clone()),
        registered: false,
        devices: Some(device_ids(state, &user.user_id).await?),
        apps: Vec::new(),
    })
}

async fn save(state: &AppState, session: &BrowserSession) -> Result<HeaderValue, OAuthError> {
    let ends = ends(state, session);
    // the cookie is kept as long as the session can last: an app signs in without this browser
    let max_age = state.config.lifetimes.browser_session.as_secs();
    loop {
        let id = crypto::random_secret();
        if state
            .store
            .insert(KIND, &crypto::secret_key(&id), session, Some(ends))
            .await?
        {
            return Ok(set_cookie(state, SESSION_COOKIE, &id, Some(max_age)));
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

/// Revokes earlier sessions after the user changed the password to `password`, and issues a new
/// cookie for the current browser. `None` if that is not the password any more: someone else
/// changed it since, which signs this browser out too. `forget_devices`: the user is about to
/// sign them all out on these pages, where this browser stays signed in.
pub(crate) async fn restart_all(
    state: &AppState,
    current: &Current,
    password: &str,
    forget_devices: bool,
) -> Result<Option<HeaderValue>, OAuthError> {
    let user_id = &current.user.user_id;
    invalidate_all(state, user_id).await?;
    state.store.delete(KIND, &current.key).await?;
    let generation = generation(state, user_id).await?;
    // its credential version is that of this password, not of one that came after it
    let checked = state.host.check_password(user_id, password).await?;
    let Some(user) = checked.filter(|u| u.user_id == *user_id) else {
        return Ok(None);
    };
    let mut session = new(state, &user, generation, &Next::ACCOUNT).await?;
    if forget_devices {
        session.devices = Some(Vec::new());
    } else {
        session.apps.clone_from(&current.session.apps);
    }
    save(state, &session).await.map(Some)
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
        // which ends it when it is used: it does not say with which password it began, and
        // which devices the account had
        assert!(session.credential_version.is_none());
        assert!(session.devices.is_none());
        assert!(session.valid_in(None));
        assert!(session.valid_in(Some(&Epoch::Before(5))));
        assert!(!session.valid_in(Some(&Epoch::Before(6))));
        assert!(!session.valid_in(Some(&Epoch::Generation("new".into()))));
    }
}
