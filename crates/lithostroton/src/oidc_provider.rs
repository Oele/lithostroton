//! OpenID Connect authorization-code login with an operator-configured identity provider.
//! Protocol verification follows OpenID Connect Core 1.0 §3.1.3.7 and Discovery §4.3.

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime},
};

use openidconnect::{
    AccessTokenHash, AsyncHttpClient, AuthType, AuthorizationCode, ClaimsVerificationError,
    ClientId, ClientSecret, CsrfToken, DiscoveryError, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, HttpRequest, HttpResponse, IssuerUrl, JwsSigningAlgorithm, Nonce,
    OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError,
    Scope, SignatureVerificationError, TokenResponse,
    core::{
        CoreAuthPrompt, CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod,
        CoreJsonWebKeySet, CoreProviderMetadata, CoreTokenResponse,
    },
};
use url::Url;

const MAX_RESPONSE: usize = 1024 * 1024;
const INVALID_TOKEN: &str = "The identity provider returned an invalid ID token.";
const INVALID_URL: &str = "The identity provider's endpoint URL is invalid.";
const UNAVAILABLE: &str = "The identity provider's configuration is unavailable or invalid.";
const CLOCK_SKEW: Duration = Duration::from_secs(60);
/// How long a provider's discovery document and keys are used before they are fetched again.
const METADATA_TTL: Duration = Duration::from_secs(10 * 60);
/// An ID token signed with a key that is not in the cached set fetches the keys again, but no
/// more often than this.
const KEYS_REFETCH: Duration = Duration::from_secs(60);

/// An upstream provider registered by the homeserver operator. Register the exact callback URL
/// shown by Lithostroton at this provider. The issuer string includes any significant trailing slash.
#[derive(Clone)]
pub struct OidcProvider {
    pub id: String,
    pub label: String,
    pub issuer: String,
    client_id: String,
    client_secret: Option<String>,
    /// The provider's discovery document and keys, shared by the clones of this provider.
    cache: Arc<Mutex<Cache>>,
}

#[derive(Default)]
struct Cache {
    /// The discovery document with the provider's keys, and when it was fetched.
    metadata: Option<(SystemTime, CoreProviderMetadata)>,
    /// When the keys were last fetched, or a fetch was tried.
    keys: Option<SystemTime>,
}

/// Whether `since` is less than `period` before `now`; not if the clock went back.
fn within(since: SystemTime, now: SystemTime, period: Duration) -> bool {
    now.duration_since(since).is_ok_and(|age| age < period)
}

impl fmt::Debug for OidcProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcProvider")
            .field("id", &self.id)
            .field("label", &self.label)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// Identity claims from a verified ID token. Identify an account by the combination of
/// issuer and subject. Profile claims can change and need not be unique.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedIdentity {
    pub issuer: String,
    pub subject: String,
    pub preferred_username: Option<String>,
    pub name: Option<String>,
    pub verified_email: Option<String>,
}

type UpstreamClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

fn endpoint_allowed(url: &Url, loopback_http: bool) -> bool {
    url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.fragment().is_none()
        && (url.scheme() == "https"
            || (loopback_http && url.scheme() == "http" && url.host_str() == Some("127.0.0.1")))
}

/// An endpoint for the log, without its query.
fn endpoint_name(url: &Url) -> String {
    format!("{}{}", url.origin().ascii_serialization(), url.path())
}

/// All HTTP calls, including JWKS retrieval inside discovery, use the same transport policy.
struct ProviderHttp {
    client: reqwest::Client,
    loopback_http: bool,
    /// The provider's identifier, for the log.
    provider: String,
}

impl ProviderHttp {
    async fn request(&self, request: HttpRequest) -> io::Result<HttpResponse> {
        let request =
            reqwest::Request::try_from(request).map_err(|_| io::Error::other(INVALID_URL))?;
        let endpoint = endpoint_name(request.url());
        let refuse = |reason: &'static str| {
            tracing::warn!(
                provider = %self.provider,
                %endpoint,
                reason,
                "a request to the identity provider failed"
            );
            io::Error::other(reason)
        };
        if !endpoint_allowed(request.url(), self.loopback_http) {
            return Err(refuse("endpoint not allowed"));
        }
        let mut response = self.client.execute(request).await.map_err(|e| {
            refuse(if e.is_timeout() {
                "timed out"
            } else {
                "connection failed"
            })
        })?;
        let status = response.status();
        if status.is_redirection() {
            return Err(refuse("redirect not followed"));
        }
        if !status.is_success() {
            tracing::warn!(
                provider = %self.provider,
                %endpoint,
                status = status.as_u16(),
                "the identity provider answered with an error status"
            );
            return Err(io::Error::other("OIDC endpoint returned an error"));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE as u64)
        {
            return Err(refuse("response over 1 MiB"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| refuse("response interrupted"))?
        {
            if chunk.len() > MAX_RESPONSE - bytes.len() {
                return Err(refuse("response over 1 MiB"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut result = http::Response::new(bytes);
        *result.status_mut() = status;
        *result.headers_mut() = std::mem::take(response.headers_mut());
        Ok(result)
    }
}

fn discovery_reason(e: &DiscoveryError<io::Error>) -> &'static str {
    match e {
        DiscoveryError::Request(_) => "request failed",
        DiscoveryError::Response(..) => "unexpected response",
        DiscoveryError::Parse(_) => "invalid document",
        DiscoveryError::Validation(_) => "issuer mismatch",
        DiscoveryError::UrlParse(_) => "invalid URL",
        _ => "other",
    }
}

impl<'a> AsyncHttpClient<'a> for ProviderHttp {
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<HttpResponse>> + Send + 'a>>;
    fn call(&'a self, request: HttpRequest) -> Self::Future {
        Box::pin(self.request(request))
    }
}

impl OidcProvider {
    pub fn new(
        id: impl Into<String>,
        label: impl Into<String>,
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            issuer: issuer.into(),
            client_id: client_id.into(),
            client_secret,
            cache: Arc::default(),
        }
    }

    fn cache(&self) -> MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn validate(&self, local_issuer: &Url) -> Result<(), &'static str> {
        if !crate::login::is_ref(&self.id)
            || self.label.trim().is_empty()
            || self.label.chars().any(char::is_control)
        {
            return Err("The identity provider needs a short identifier and a display name.");
        }
        if self.client_id.is_empty() || self.client_secret.as_deref() == Some("") {
            return Err("The identity provider's client credentials are empty.");
        }
        let issuer = Url::parse(&self.issuer).map_err(|_| INVALID_URL)?;
        if issuer.query().is_some()
            || !endpoint_allowed(&issuer, crate::config::is_loopback(local_issuer))
        {
            return Err(INVALID_URL);
        }
        Ok(())
    }

    fn http(&self, callback: &str) -> Result<ProviderHttp, &'static str> {
        let local = Url::parse(callback).map_err(|_| INVALID_URL)?;
        self.validate(&local)?;
        let remote = Url::parse(&self.issuer).map_err(|_| INVALID_URL)?;
        let loopback_http = crate::config::is_loopback(&local)
            && remote.scheme() == "http"
            && remote.host_str() == Some("127.0.0.1");
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|_| "OIDC transport unavailable.")?;
        Ok(ProviderHttp {
            client,
            loopback_http,
            provider: self.id.clone(),
        })
    }

    fn cached(&self, now: SystemTime) -> Option<CoreProviderMetadata> {
        match &self.cache().metadata {
            Some((fetched, metadata)) if within(*fetched, now, METADATA_TTL) => {
                Some(metadata.clone())
            }
            _ => None,
        }
    }

    /// The provider's discovery document with its keys: cached for [`METADATA_TTL`], so that
    /// a sign-in does not wait for discovery at its start and again at its callback.
    async fn metadata(
        &self,
        http: &ProviderHttp,
        now: SystemTime,
    ) -> Result<CoreProviderMetadata, &'static str> {
        if let Some(metadata) = self.cached(now) {
            return Ok(metadata);
        }
        let issuer = IssuerUrl::new(self.issuer.clone()).map_err(|_| INVALID_URL)?;
        let metadata = CoreProviderMetadata::discover_async(issuer, http)
            .await
            .map_err(|e| {
                tracing::warn!(
                    provider = %self.id,
                    reason = discovery_reason(&e),
                    "discovery of the identity provider failed"
                );
                UNAVAILABLE
            })?;
        if !endpoint_allowed(metadata.authorization_endpoint().url(), http.loopback_http)
            || !metadata
                .token_endpoint()
                .is_some_and(|endpoint| endpoint_allowed(endpoint.url(), http.loopback_http))
        {
            tracing::warn!(
                provider = %self.id,
                reason = "endpoint not allowed",
                "discovery of the identity provider failed"
            );
            return Err(INVALID_URL);
        }
        let mut cache = self.cache();
        cache.metadata = Some((now, metadata.clone()));
        cache.keys = Some(now);
        Ok(metadata)
    }

    /// The provider's keys fetched again for an ID token signed with a key not in the cached
    /// set (a provider can rotate its key between discovery and the token exchange), at most
    /// once per [`KEYS_REFETCH`].
    async fn refetch_keys(
        &self,
        http: &ProviderHttp,
        metadata: CoreProviderMetadata,
        now: SystemTime,
    ) -> Option<CoreProviderMetadata> {
        {
            let mut cache = self.cache();
            if cache
                .keys
                .is_some_and(|fetched| within(fetched, now, KEYS_REFETCH))
            {
                return None;
            }
            cache.keys = Some(now);
        }
        let keys = CoreJsonWebKeySet::fetch_async(metadata.jwks_uri(), http)
            .await
            .map_err(|e| {
                tracing::warn!(
                    provider = %self.id,
                    reason = discovery_reason(&e),
                    "fetching the identity provider's keys failed"
                );
            })
            .ok()?;
        let metadata = metadata.set_jwks(keys);
        if let Some((_, cached)) = &mut self.cache().metadata {
            *cached = metadata.clone();
        }
        Some(metadata)
    }

    fn client(
        &self,
        callback: &str,
        metadata: CoreProviderMetadata,
    ) -> Result<UpstreamClient, &'static str> {
        let mut method = AuthType::BasicAuth;
        if let (Some(_), Some(methods)) = (
            &self.client_secret,
            metadata.token_endpoint_auth_methods_supported(),
        ) && !methods.contains(&CoreClientAuthMethod::ClientSecretBasic)
        {
            if !methods.contains(&CoreClientAuthMethod::ClientSecretPost) {
                tracing::warn!(
                    provider = %self.id,
                    reason = "no supported client authentication method",
                    "the identity provider cannot be used"
                );
                return Err(
                    "The identity provider requires an unsupported client authentication method.",
                );
            }
            method = AuthType::RequestBody;
        }
        Ok(CoreClient::from_provider_metadata(
            metadata,
            ClientId::new(self.client_id.clone()),
            self.client_secret.clone().map(ClientSecret::new),
        )
        .set_auth_type(method)
        .set_redirect_uri(RedirectUrl::new(callback.to_owned()).map_err(|_| INVALID_URL)?))
    }

    pub(crate) async fn authorization_url(
        &self,
        callback: &str,
        state: &str,
        nonce: &str,
        verifier: &str,
        force_login: bool,
        now: SystemTime,
    ) -> Result<Url, &'static str> {
        if !(43..=128).contains(&verifier.len()) {
            return Err("Invalid PKCE verifier.");
        }
        let http = self.http(callback)?;
        let client = self.client(callback, self.metadata(&http, now).await?)?;
        let state = CsrfToken::new(state.to_owned());
        let nonce = Nonce::new(nonce.to_owned());
        let mut request = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || state,
                move || nonce,
            )
            .add_scope(Scope::new("profile".into()))
            .add_scope(Scope::new("email".into()))
            .set_pkce_challenge(PkceCodeChallenge::from_code_verifier_sha256(
                &PkceCodeVerifier::new(verifier.into()),
            ));
        if force_login {
            request = request
                .add_prompt(CoreAuthPrompt::Login)
                .set_max_age(Duration::ZERO);
        }
        Ok(request.url().0)
    }

    pub(crate) async fn exchange(
        &self,
        callback: &str,
        code: &str,
        nonce: &str,
        verifier: &str,
        authenticated_since: Option<SystemTime>,
        now: SystemTime,
    ) -> Result<VerifiedIdentity, &'static str> {
        let http = self.http(callback)?;
        let metadata = self.metadata(&http, now).await?;
        let client = self.client(callback, metadata.clone())?;
        let tokens = client
            .exchange_code(AuthorizationCode::new(code.into()))
            .map_err(|_| INVALID_URL)?
            .set_pkce_verifier(PkceCodeVerifier::new(verifier.into()))
            .request_async(&http)
            .await
            .map_err(|e| {
                let reason = match e {
                    RequestTokenError::Request(_) => "request failed",
                    RequestTokenError::ServerResponse(_) => "error response",
                    RequestTokenError::Parse(..) => "invalid token response",
                    RequestTokenError::Other(_) => "other",
                };
                tracing::warn!(provider = %self.id, reason, "the code exchange failed");
                "The identity provider refused the code exchange."
            })?;
        let claims = match self.identity(&client, &tokens, nonce, authenticated_since) {
            Err(IdentityError::UnknownKey) => match self.refetch_keys(&http, metadata, now).await {
                Some(metadata) => self.identity(
                    &self.client(callback, metadata)?,
                    &tokens,
                    nonce,
                    authenticated_since,
                ),
                None => Err(IdentityError::UnknownKey),
            },
            result => result,
        };
        claims.map_err(|e| {
            tracing::warn!(provider = %self.id, reason = e.reason(), "ID token rejected");
            INVALID_TOKEN
        })
    }

    fn identity(
        &self,
        client: &UpstreamClient,
        tokens: &CoreTokenResponse,
        nonce: &str,
        authenticated_since: Option<SystemTime>,
    ) -> Result<VerifiedIdentity, IdentityError> {
        use IdentityError::Invalid;
        let id = tokens.id_token().ok_or(Invalid("no ID token"))?;
        let alg = id
            .signing_alg()
            .map_err(|_| Invalid("unsupported algorithm"))?;
        if alg.key_type().is_none() || alg.uses_shared_secret() {
            return Err(Invalid("algorithm not allowed"));
        }
        let verifier = client.id_token_verifier();
        let claims = id
            .claims(&verifier, &Nonce::new(nonce.to_owned()))
            .map_err(|err| match err {
                ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::NoMatchingKey,
                ) => IdentityError::UnknownKey,
                ClaimsVerificationError::SignatureVerification(_) => Invalid("invalid signature"),
                ClaimsVerificationError::Expired(_) => Invalid("expired"),
                ClaimsVerificationError::InvalidAudience(_) => Invalid("wrong audience"),
                ClaimsVerificationError::InvalidIssuer(_) => Invalid("wrong issuer"),
                ClaimsVerificationError::InvalidNonce(_) => Invalid("wrong nonce"),
                ClaimsVerificationError::InvalidSubject(_) => Invalid("invalid subject"),
                _ => Invalid("invalid claims"),
            })?;
        let azp = claims.authorized_party();
        if azp.is_some_and(|party| party.as_str() != self.client_id)
            || (claims.audiences().len() > 1 && azp.is_none())
        {
            return Err(Invalid("wrong authorized party"));
        }
        if let Some(since) = authenticated_since {
            let auth_time = claims.auth_time().ok_or(Invalid("no auth_time"))?.into();
            if !fresh_authentication(auth_time, since, SystemTime::now()) {
                return Err(Invalid("authentication not fresh"));
            }
        }
        if let Some(expected) = claims.access_token_hash() {
            let key = id
                .signing_key(&verifier)
                .map_err(|_| Invalid("invalid signature"))?;
            let hash = AccessTokenHash::from_token(tokens.access_token(), alg, key)
                .map_err(|_| Invalid("access token hash mismatch"))?;
            if &hash != expected {
                return Err(Invalid("access token hash mismatch"));
            }
        }
        let subject = claims.subject().as_str();
        if subject.is_empty()
            || subject.len() > 255
            || !subject
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_control())
        {
            return Err(Invalid("invalid subject"));
        }
        Ok(VerifiedIdentity {
            issuer: claims.issuer().as_str().to_owned(),
            subject: subject.to_owned(),
            preferred_username: claims
                .preferred_username()
                .map(|name| name.as_str().to_owned()),
            name: claims
                .name()
                .and_then(|names| names.get(None))
                .map(|name| name.as_str().to_owned()),
            verified_email: claims
                .email()
                .filter(|_| claims.email_verified() == Some(true))
                .and_then(|email| crate::email::normalize_address(email.as_str())),
        })
    }
}

enum IdentityError {
    UnknownKey,
    /// Refused, with the reason for the log.
    Invalid(&'static str),
}

impl IdentityError {
    fn reason(&self) -> &'static str {
        match self {
            IdentityError::UnknownKey => "unknown signing key",
            IdentityError::Invalid(reason) => reason,
        }
    }
}

fn fresh_authentication(auth_time: SystemTime, since: SystemTime, now: SystemTime) -> bool {
    since.duration_since(auth_time).unwrap_or_default() <= CLOCK_SKEW
        && auth_time.duration_since(now).unwrap_or_default() <= CLOCK_SKEW
}

#[cfg(test)]
mod tests {
    use super::*;
    use openidconnect::{
        PrivateSigningKey,
        core::{
            CoreEdDsaPrivateSigningKey, CoreIdToken, CoreIdTokenClaims, CoreJsonWebKeySet,
            CoreJwsSigningAlgorithm,
        },
    };
    use serde_json::json;

    #[test]
    fn signed_id_tokens_bind_nonce_authorized_party_and_authentication_time() {
        let provider = OidcProvider::new("lab", "Lab", "https://id.example", "client", None);
        // A lab-only PKCS#8 Ed25519 key containing a 32-byte zero seed.
        let key = CoreEdDsaPrivateSigningKey::from_ed25519_pem(
            concat!(
                "-----BEGIN PRIVATE KEY-----\n",
                "MC4CAQAwBQYDK2VwBCIEIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n",
                "-----END PRIVATE KEY-----\n",
            ),
            None,
        )
        .unwrap();
        let metadata: CoreProviderMetadata = serde_json::from_value(json!({
            "issuer": provider.issuer, "authorization_endpoint": "https://id.example/authorize",
            "jwks_uri": "https://id.example/keys", "response_types_supported": ["code"],
            "subject_types_supported": ["public"], "id_token_signing_alg_values_supported": ["EdDSA"],
        })).unwrap();
        let client = CoreClient::from_provider_metadata(
            metadata.set_jwks(CoreJsonWebKeySet::new(vec![key.as_verification_key()])),
            ClientId::new(provider.client_id.clone()),
            None,
        );
        let now = SystemTime::now();
        let timestamp = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let token = |azp: &str, auth_time: u64| {
            let claims: CoreIdTokenClaims = serde_json::from_value(json!({
                "iss": provider.issuer, "sub": "persistent-subject", "aud": ["client"], "exp": timestamp + 300,
                "iat": timestamp, "nonce": "transaction nonce", "azp": azp, "auth_time": auth_time,
            })).unwrap();
            let signed =
                CoreIdToken::new(claims, &key, CoreJwsSigningAlgorithm::EdDsa, None, None).unwrap();
            serde_json::from_value::<CoreTokenResponse>(json!({
                "token_type": "Bearer", "access_token": "fixture", "id_token": signed.to_string()
            }))
            .unwrap()
        };
        let valid = token("client", timestamp);
        assert!(
            provider
                .identity(&client, &valid, "transaction nonce", Some(now))
                .is_ok()
        );
        assert!(
            provider
                .identity(&client, &valid, "another nonce", Some(now))
                .is_err()
        );
        assert!(
            provider
                .identity(
                    &client,
                    &token("other client", timestamp),
                    "transaction nonce",
                    Some(now)
                )
                .is_err()
        );
        assert!(
            provider
                .identity(
                    &client,
                    &token("client", timestamp - 120),
                    "transaction nonce",
                    Some(now)
                )
                .is_err()
        );
    }

    #[test]
    fn only_a_loopback_lab_can_configure_a_plaintext_loopback_provider() {
        let lab: Url = "http://localhost:39400".parse().unwrap();
        let public: Url = "https://homeserver.example".parse().unwrap();
        let provider = |issuer| {
            OidcProvider::new(
                "test",
                "Provider",
                issuer,
                "client",
                Some("private secret".into()),
            )
        };
        assert!(
            provider("http://127.0.0.1:39412/issuer")
                .validate(&lab)
                .is_ok()
        );
        assert!(
            provider("http://127.0.0.1:39412/issuer")
                .validate(&public)
                .is_err()
        );
        for issuer in [
            "http://outside.example",
            "https://example.org/#fragment",
            "https://user:pass@example.org",
            "https://example.org/?issuer=example",
        ] {
            assert!(provider(issuer).validate(&lab).is_err());
        }
        let secure = provider("https://example.org/openid/");
        assert!(secure.validate(&public).is_ok());
        assert!(!format!("{secure:?}").contains("private secret"));
    }

    #[test]
    fn provider_endpoints_need_https_outside_a_loopback_lab() {
        let url = |u: &str| Url::parse(u).unwrap();
        assert!(!endpoint_allowed(
            &url("http://127.0.0.1:39412/keys"),
            false
        ));
        assert!(endpoint_allowed(&url("http://127.0.0.1:39412/keys"), true));
        assert!(!endpoint_allowed(&url("http://localhost:39412/keys"), true));
        assert!(!endpoint_allowed(&url("http://id.example/keys"), true));
        assert!(endpoint_allowed(&url("https://id.example/keys"), false));
        assert_eq!(
            endpoint_name(&url("https://id.example:8443/token?secret=1#x")),
            "https://id.example:8443/token"
        );
    }

    #[test]
    fn cached_metadata_expires_and_a_clock_that_went_back_refetches() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        assert!(within(t, t, METADATA_TTL));
        assert!(within(
            t,
            t + METADATA_TTL - Duration::from_secs(1),
            METADATA_TTL
        ));
        assert!(!within(t, t + METADATA_TTL, METADATA_TTL));
        assert!(!within(t, t - Duration::from_secs(1), METADATA_TTL));
    }

    #[test]
    fn fresh_login_allows_bounded_clock_skew() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(180);
        assert!(fresh_authentication(now - CLOCK_SKEW, now, now));
        assert!(!fresh_authentication(
            now - CLOCK_SKEW - Duration::from_secs(1),
            now,
            now
        ));
        assert!(!fresh_authentication(
            now + CLOCK_SKEW + Duration::from_secs(1),
            now,
            now
        ));
    }
}
