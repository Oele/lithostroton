//! Additional scope for the homeserver admin API.

use crate::{
    HostError, NewSession, Tokens,
    http_util::{Csrf, check_form},
    lang::t,
    pages::hidden,
    state::AppState,
};
use async_trait::async_trait;
use http::HeaderMap;

/// Scope requested by administrative tools in addition to the Matrix API and device scopes.
pub const ADMIN_SCOPE: &str = "urn:synapse:admin:*";

/// Optional host operations for privileged OAuth sessions. Use a trusted client registration
/// and the user's current administrative privileges to decide whether to authorize a pair.
/// Check the current policy and the token's actual granted scope on **every admin API call**.
/// Granting a role later must never elevate an ordinary session.
///
/// A public client's `client_id` is not an identity: clients do not authenticate, and anyone
/// who registers identical metadata gets the same `client_id`. What a trusted `client_id`
/// guarantees is where its tokens go: Lithostroton grants [`ADMIN_SCOPE`] only through the
/// authorization code grant, whose code reaches only a redirect URI of the registration, and
/// refuses it on the device authorization grant, whose tokens go to whoever polls. Trust a
/// registration only for redirect URIs that nobody else can receive.
#[async_trait]
pub trait AdminAuthorization: Send + Sync {
    /// May this active user give this particular client administrative access? Asked on the
    /// consent page and again before tokens are issued or refreshed.
    async fn allows(&self, user_id: &str, client_id: &str) -> Result<bool, HostError>;

    /// In the same transaction as issuing the tokens, recheck user and client eligibility,
    /// active account state, and the supplied credential version (when present).
    /// Save the exact scope with the session. Refuse the entire grant if any check fails.
    async fn create_admin_session(
        &self,
        new: NewSession,
        credential_version: Option<&str>,
    ) -> Result<Tokens, HostError>;

    /// Refresh only a live administrative session of this client. Recheck user and client
    /// policy and the session's scope atomically with rotation, including on retries.
    async fn refresh_admin_session(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<Option<Tokens>, HostError>;
}

pub(crate) fn requested(scope: &str) -> bool {
    scope.split(' ').any(|s| s == ADMIN_SCOPE)
}

/// Why the device authorization endpoint refuses [`ADMIN_SCOPE`].
pub(crate) const DEVICE_REFUSED: &str = "administrator access needs the authorization code grant";

pub(crate) async fn allowed(state: &AppState, user: &str, client: &str) -> Result<bool, HostError> {
    match state.host.admin_authorization() {
        Some(policy) => policy.allows(user, client).await,
        None => Ok(false),
    }
}

/// What the consent page says of a request for [`ADMIN_SCOPE`].
pub(crate) fn warning() -> String {
    format!(
        "<p class=\"alert\">{}</p>\n",
        t!(
            "<strong>Administrator access requested.</strong> This app will be able to \
             administer the homeserver on your behalf, including managing other users and rooms."
        )
    )
}

/// Bind privileged consent to the displayed request and the account that read it.
pub(crate) fn confirmation(state: &AppState, csrf: &Csrf, request: &str, user: &str) -> String {
    hidden(
        "admin_confirmation",
        &csrf.token(state, &format!("admin:{request}:{user}")),
    )
}

pub(crate) fn confirmed(
    state: &AppState,
    headers: &HeaderMap,
    request: &str,
    user: &str,
    value: Option<&str>,
) -> bool {
    check_form(state, headers, &format!("admin:{request}:{user}"), value)
}
