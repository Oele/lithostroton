//! The token endpoint (RFC 6749 section 3.2): the authorization code grant with PKCE, the
//! refresh token grant with rotation, and the device code grant of RFC 8628.

use axum::{
    Json,
    body::Bytes,
    extract::State,
    response::{IntoResponse, Response},
};
use http::{HeaderMap, HeaderValue, header};
use serde_json::json;

use crate::{
    authorize::{CodeGrant, KIND_CODE},
    client::{self, Client, GRANT_AUTHORIZATION_CODE, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN},
    crypto, device,
    error::OAuthError,
    form::{Params, is_form},
    host::{NewSession, TokenKind, TokenStatus, Tokens},
    http_util::Peer,
    scope::same_scope,
    state::AppState,
};

/// `POST token_endpoint`
pub(crate) async fn token_endpoint(
    State(state): State<AppState>,
    peer: Peer,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match token(&state, &peer, &headers, &body).await {
        Ok(resp) => resp,
        Err(e) => e.into_response(),
    }
}

async fn token(
    state: &AppState,
    peer: &Peer,
    headers: &HeaderMap,
    body: &[u8],
) -> Result<Response, OAuthError> {
    if !is_form(headers) {
        return Err(OAuthError::invalid_request(
            "the body must be application/x-www-form-urlencoded",
        ));
    }
    let params = Params::parse(body)
        .map_err(|r| OAuthError::invalid_request(format!("{} appears twice", r.0)))?;
    let grant_type = params.get("grant_type");
    if let Err(wait) = state.limits.token.check(&peer.0) {
        // a 4xx answer to a refresh makes the client sign out (the specification's "Token
        // refresh flow"): a refresh over the limit gets a 503 and tries again
        return Err(if grant_type == Some(GRANT_REFRESH_TOKEN) {
            OAuthError::temporarily_unavailable(Some(wait))
        } else {
            OAuthError::rate_limited(wait)
        });
    }
    if headers.contains_key(header::AUTHORIZATION) {
        // only public clients are registered: no client authenticates
        return Err(OAuthError {
            www_authenticate: true,
            ..OAuthError::invalid_client(
                "client authentication is not supported: public clients only",
            )
        });
    }
    let Some(grant_type) = grant_type else {
        return Err(OAuthError::invalid_request("grant_type is required"));
    };
    let known = [
        GRANT_AUTHORIZATION_CODE,
        GRANT_REFRESH_TOKEN,
        GRANT_DEVICE_CODE,
    ];
    if !known.contains(&grant_type)
        || (grant_type == GRANT_DEVICE_CODE && !state.config.device_authorization)
    {
        return Err(OAuthError::unsupported_grant_type(format!(
            "grant_type {grant_type} is not supported"
        )));
    }
    let client = authenticate_client(state, &params).await?;
    if !client.allows_grant(grant_type) {
        return Err(OAuthError::unauthorized_client(format!(
            "the client did not register the {grant_type} grant"
        )));
    }
    let (tokens, scope) = match grant_type {
        GRANT_AUTHORIZATION_CODE => authorization_code(state, &client, &params).await?,
        GRANT_REFRESH_TOKEN => refresh_token(state, &client, &params).await?,
        _ => device::device_code_grant(state, &client, &params).await?,
    };
    Ok(token_response(&tokens, &scope))
}

/// The client of a request to the token endpoint: a public client names itself with
/// `client_id` (RFC 6749 section 3.2.1).
pub(crate) async fn authenticate_client(
    state: &AppState,
    params: &Params,
) -> Result<Client, OAuthError> {
    let Some(client_id) = params.get("client_id") else {
        return Err(OAuthError::invalid_request("client_id is required"));
    };
    client::find(state, client_id)
        .await?
        .ok_or_else(|| OAuthError::invalid_client("unknown client"))
}

/// The successful answer (RFC 6749 section 5.1), never cached.
pub(crate) fn token_response(tokens: &Tokens, scope: &str) -> Response {
    let body = json!({
        "access_token": tokens.access_token,
        "token_type": "Bearer",
        "expires_in": tokens.expires_in.as_secs(),
        "refresh_token": tokens.refresh_token,
        "scope": scope,
    });
    let mut resp = Json(body).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    resp
}

/// Whether `verifier` is a PKCE code verifier: 43 to 128 unreserved characters (RFC 7636
/// section 4.1).
fn is_code_verifier(verifier: &str) -> bool {
    (43..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

async fn authorization_code(
    state: &AppState,
    client: &Client,
    params: &Params,
) -> Result<(Tokens, String), OAuthError> {
    let Some(code) = params.get("code") else {
        return Err(OAuthError::invalid_request("code is required"));
    };
    let key = crypto::secret_key(code);
    let grant = use_code(state, &key).await?;
    let tokens = match exchange_code(state, client, params, &grant).await {
        Ok(tokens) => tokens,
        Err(e) => {
            // A code that failed a check is gone, and its verifier cannot be guessed at. It made
            // no session that a next use would have to end.
            if let Err(e) = state.store.delete(KIND_CODE, &key).await {
                tracing::warn!(error = %e, "a refused authorization code was not deleted");
            }
            return Err(e);
        }
    };
    // Used again while the session was being made: that use found no session to end yet.
    if state
        .store
        .get::<CodeGrant>(KIND_CODE, &key)
        .await?
        .is_none()
    {
        state
            .host
            .end_session(&grant.user_id, &grant.device_id)
            .await?;
        return Err(OAuthError::invalid_grant("the code is not valid"));
    }
    tracing::info!(
        client_id = %client.client_id,
        user_id = %grant.user_id,
        device_id = %grant.device_id,
        "authorization code exchanged"
    );
    Ok((tokens, grant.scope))
}

/// Marks a code as used, so that it works once, and gives its grant. The mark is on the code's
/// own entry: at no moment is the code unknown to a second use.
async fn use_code(state: &AppState, key: &str) -> Result<CodeGrant, OAuthError> {
    let invalid = || OAuthError::invalid_grant("the code is not valid");
    loop {
        let Some(read) = state.store.get::<CodeGrant>(KIND_CODE, key).await? else {
            return Err(invalid());
        };
        if read.value.used {
            // Whoever has the code now may not be the client, so the session it made ends
            // (RFC 6749 section 4.1.2). Taken, so that this happens once.
            if let Some(used) = state.store.take::<CodeGrant>(KIND_CODE, key).await? {
                tracing::warn!(
                    user_id = %used.user_id,
                    device_id = %used.device_id,
                    "an authorization code was used twice: ending the session it made"
                );
                state
                    .host
                    .end_session(&used.user_id, &used.device_id)
                    .await?;
            }
            return Err(invalid());
        }
        let grant = CodeGrant {
            used: true,
            ..read.value
        };
        let expires = state.now() + state.config.lifetimes.authorization_code;
        if state
            .store
            .replace(KIND_CODE, key, &read.raw, &grant, Some(expires))
            .await?
        {
            return Ok(grant);
        }
        // another use of the code came first: this one is the second
    }
}

/// Checks the request against the code's grant and creates the session.
async fn exchange_code(
    state: &AppState,
    client: &Client,
    params: &Params,
    grant: &CodeGrant,
) -> Result<Tokens, OAuthError> {
    if !crypto::ct_eq(grant.client_id.as_bytes(), client.client_id.as_bytes()) {
        return Err(OAuthError::invalid_grant(
            "the code was issued to another client",
        ));
    }
    if params.get("redirect_uri") != Some(grant.redirect_uri.as_str()) {
        return Err(OAuthError::invalid_grant(
            "redirect_uri is not the one of the authorization request",
        ));
    }
    let Some(verifier) = params.get("code_verifier") else {
        return Err(OAuthError::invalid_grant("code_verifier is required"));
    };
    if !is_code_verifier(verifier)
        || !crypto::ct_eq(
            crypto::s256(verifier).as_bytes(),
            grant.code_challenge.as_bytes(),
        )
    {
        return Err(OAuthError::invalid_grant(
            "the code_verifier does not match",
        ));
    }
    start_session(
        state,
        client,
        &grant.user_id,
        &grant.device_id,
        &grant.scope,
        grant.generation.as_deref(),
        grant.credential_version.as_deref(),
    )
    .await
}

/// Creates the session of a grant, for a user who may still sign in.
pub(crate) async fn start_session(
    state: &AppState,
    client: &Client,
    user_id: &str,
    device_id: &str,
    scope: &str,
    generation: Option<&str>,
    credential_version: Option<&str>,
) -> Result<Tokens, OAuthError> {
    if crate::session::generation(state, user_id).await?.as_deref() != generation {
        return Err(OAuthError::invalid_grant(
            "the approving session was revoked",
        ));
    }
    if state.host.user(user_id).await?.is_none() {
        return Err(OAuthError::invalid_grant("the user can no longer sign in"));
    }
    let new = NewSession {
        user_id: user_id.to_owned(),
        device_id: device_id.to_owned(),
        client_id: client.client_id.clone(),
        client_name: client.metadata.client_name.clone(),
        scope: scope.to_owned(),
    };
    client::keep(state, client).await?;
    if crate::admin::requested(scope) {
        let admin = admin_policy(state, user_id, &client.client_id).await?;
        if state.host.account_email().is_some() != credential_version.is_some() {
            return Err(OAuthError::invalid_grant("sign in again"));
        }
        return Ok(admin.create_admin_session(new, credential_version).await?);
    }
    match state.host.account_email() {
        Some(mail) => {
            let version =
                credential_version.ok_or_else(|| OAuthError::invalid_grant("sign in again"))?;
            Ok(mail.create_session_versioned(new, version).await?)
        }
        None if credential_version.is_none() => Ok(state.host.create_session(new).await?),
        None => Err(OAuthError::invalid_grant("sign in again")),
    }
}

/// The host's administrator policy, if it still lets this user give this client administrator
/// access. Asked before every issue and refresh of administrator tokens, whatever the host's
/// own issuing operations check: the consent page's answer is not enough.
async fn admin_policy<'a>(
    state: &'a AppState,
    user_id: &str,
    client_id: &str,
) -> Result<&'a dyn crate::AdminAuthorization, OAuthError> {
    let admin = state
        .host
        .admin_authorization()
        .ok_or_else(|| OAuthError::invalid_grant("administrator access is disabled"))?;
    if !admin.allows(user_id, client_id).await? {
        tracing::info!(
            user_id,
            client_id,
            "administrator access is no longer allowed: tokens refused"
        );
        return Err(OAuthError::invalid_grant(
            "administrator access is not allowed for this account and application",
        ));
    }
    Ok(admin)
}

async fn refresh_token(
    state: &AppState,
    client: &Client,
    params: &Params,
) -> Result<(Tokens, String), OAuthError> {
    let Some(refresh) = params.get("refresh_token") else {
        return Err(OAuthError::invalid_request("refresh_token is required"));
    };
    let session = match state.host.token_status(refresh).await? {
        TokenStatus::Active {
            kind: TokenKind::Refresh,
            session,
        } => session,
        TokenStatus::Replaced { session } => {
            // an old refresh token came back after its successor was used: one of the two
            // holders should not have it
            tracing::warn!(
                user_id = %session.user_id,
                device_id = %session.device_id,
                "a replaced refresh token was used: ending the session"
            );
            state
                .host
                .end_session(&session.user_id, &session.device_id)
                .await?;
            return Err(OAuthError::invalid_grant("the refresh token is not valid"));
        }
        _ => return Err(OAuthError::invalid_grant("the refresh token is not valid")),
    };
    let issued_to = session.client_id.as_deref().unwrap_or("");
    if !crypto::ct_eq(issued_to.as_bytes(), client.client_id.as_bytes()) {
        return Err(OAuthError::invalid_grant(
            "the refresh token was issued to another client",
        ));
    }
    let scope = session.scope.clone().unwrap_or_default();
    if let Some(asked) = params.get("scope")
        && !same_scope(asked, &scope)
    {
        return Err(OAuthError::invalid_scope(
            "a refresh keeps the scope of the session",
        ));
    }
    let tokens = if crate::admin::requested(&scope) {
        admin_policy(state, &session.user_id, &client.client_id)
            .await?
            .refresh_admin_session(refresh, &client.client_id)
            .await?
    } else {
        state.host.refresh_session(refresh).await?
    };
    let Some(tokens) = tokens else {
        return Err(OAuthError::invalid_grant("the refresh token is not valid"));
    };
    Ok((tokens, scope))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_verifiers() {
        assert!(is_code_verifier(&"a".repeat(43)));
        assert!(is_code_verifier(&"Az09-._~".repeat(16)));
        assert!(!is_code_verifier(&"a".repeat(42)));
        assert!(!is_code_verifier(&"a".repeat(129)));
        assert!(!is_code_verifier(&format!("{}+", "a".repeat(43))));
    }
}
