//! OpenID Connect authorization-code login with an operator-configured identity provider.
//! Protocol verification follows OpenID Connect Core 1.0 §3.1.3.7 and Discovery §4.3.

use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    time::{Duration, SystemTime},
};

use openidconnect::{
    AccessTokenHash, AsyncHttpClient, AuthType, AuthorizationCode, ClaimsVerificationError,
    ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet, EndpointSet, HttpRequest,
    HttpResponse, IssuerUrl, JwsSigningAlgorithm, Nonce, OAuth2TokenResponse, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, SignatureVerificationError, TokenResponse,
    core::{
        CoreAuthPrompt, CoreAuthenticationFlow, CoreClient, CoreClientAuthMethod,
        CoreProviderMetadata, CoreTokenResponse,
    },
};
use url::Url;

const MAX_RESPONSE: usize = 1024 * 1024;
const INVALID_TOKEN: &str = "The identity provider returned an invalid ID token.";
const INVALID_URL: &str = "The identity provider's endpoint URL is invalid.";
const CLOCK_SKEW: Duration = Duration::from_secs(60);

/// An upstream provider registered by the homeserver operator. Register the exact callback URL
/// shown by lithostroton at this provider. The issuer string includes any significant trailing slash.
#[derive(Clone)]
pub struct OidcProvider {
    pub id: String,
    pub label: String,
    pub issuer: String,
    client_id: String,
    client_secret: Option<String>,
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

/// All HTTP calls, including JWKS retrieval inside discovery, use the same transport policy.
struct ProviderHttp {
    client: reqwest::Client,
    loopback_http: bool,
}

impl ProviderHttp {
    async fn request(&self, request: HttpRequest) -> io::Result<HttpResponse> {
        let request =
            reqwest::Request::try_from(request).map_err(|_| io::Error::other(INVALID_URL))?;
        if !endpoint_allowed(request.url(), self.loopback_http) {
            return Err(io::Error::other(INVALID_URL));
        }
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|_| io::Error::other("OIDC request failed"))?;
        if !response.status().is_success() {
            return Err(io::Error::other("OIDC endpoint returned an error"));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_RESPONSE as u64)
        {
            return Err(io::Error::other("OIDC response too large"));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| io::Error::other("OIDC response failed"))?
        {
            if chunk.len() > MAX_RESPONSE - bytes.len() {
                return Err(io::Error::other("OIDC response too large"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut result = http::Response::new(bytes);
        *result.status_mut() = response.status();
        *result.headers_mut() = std::mem::take(response.headers_mut());
        Ok(result)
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
        }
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
        })
    }

    async fn client(
        &self,
        callback: &str,
        http: &ProviderHttp,
    ) -> Result<UpstreamClient, &'static str> {
        let metadata = CoreProviderMetadata::discover_async(
            IssuerUrl::new(self.issuer.clone()).map_err(|_| INVALID_URL)?,
            http,
        )
        .await
        .map_err(|_| "The identity provider's configuration is unavailable or invalid.")?;
        if !endpoint_allowed(metadata.authorization_endpoint().url(), http.loopback_http)
            || !metadata
                .token_endpoint()
                .is_some_and(|endpoint| endpoint_allowed(endpoint.url(), http.loopback_http))
        {
            return Err(INVALID_URL);
        }
        let mut method = AuthType::BasicAuth;
        if let (Some(_), Some(methods)) = (
            &self.client_secret,
            metadata.token_endpoint_auth_methods_supported(),
        ) && !methods.contains(&CoreClientAuthMethod::ClientSecretBasic)
        {
            if !methods.contains(&CoreClientAuthMethod::ClientSecretPost) {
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
    ) -> Result<Url, &'static str> {
        if !(43..=128).contains(&verifier.len()) {
            return Err("Invalid PKCE verifier.");
        }
        let http = self.http(callback)?;
        let client = self.client(callback, &http).await?;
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
    ) -> Result<VerifiedIdentity, &'static str> {
        let http = self.http(callback)?;
        let client = self.client(callback, &http).await?;
        let tokens = client
            .exchange_code(AuthorizationCode::new(code.into()))
            .map_err(|_| INVALID_URL)?
            .set_pkce_verifier(PkceCodeVerifier::new(verifier.into()))
            .request_async(&http)
            .await
            .map_err(|_| "The identity provider refused the code exchange.")?;
        let claims = match self.identity(&client, &tokens, nonce, authenticated_since) {
            // A provider can rotate its signing key between discovery and the token exchange.
            Err(IdentityError::UnknownKey) => self.identity(
                &self.client(callback, &http).await?,
                &tokens,
                nonce,
                authenticated_since,
            ),
            result => result,
        };
        claims.map_err(|_| INVALID_TOKEN)
    }

    fn identity(
        &self,
        client: &UpstreamClient,
        tokens: &CoreTokenResponse,
        nonce: &str,
        authenticated_since: Option<SystemTime>,
    ) -> Result<VerifiedIdentity, IdentityError> {
        let id = tokens.id_token().ok_or(IdentityError::Invalid)?;
        let alg = id.signing_alg().map_err(|_| IdentityError::Invalid)?;
        if alg.key_type().is_none() || alg.uses_shared_secret() {
            return Err(IdentityError::Invalid);
        }
        let verifier = client.id_token_verifier();
        let claims = id
            .claims(&verifier, &Nonce::new(nonce.to_owned()))
            .map_err(|err| match err {
                ClaimsVerificationError::SignatureVerification(
                    SignatureVerificationError::NoMatchingKey,
                ) => IdentityError::UnknownKey,
                _ => IdentityError::Invalid,
            })?;
        let azp = claims.authorized_party();
        if azp.is_some_and(|party| party.as_str() != self.client_id)
            || (claims.audiences().len() > 1 && azp.is_none())
        {
            return Err(IdentityError::Invalid);
        }
        if let Some(since) = authenticated_since {
            let auth_time = claims.auth_time().ok_or(IdentityError::Invalid)?.into();
            if !fresh_authentication(auth_time, since, SystemTime::now()) {
                return Err(IdentityError::Invalid);
            }
        }
        if let Some(expected) = claims.access_token_hash() {
            let key = id
                .signing_key(&verifier)
                .map_err(|_| IdentityError::Invalid)?;
            let hash = AccessTokenHash::from_token(tokens.access_token(), alg, key)
                .map_err(|_| IdentityError::Invalid)?;
            if &hash != expected {
                return Err(IdentityError::Invalid);
            }
        }
        let subject = claims.subject().as_str();
        if subject.is_empty()
            || subject.len() > 255
            || !subject
                .bytes()
                .all(|b| b.is_ascii() && !b.is_ascii_control())
        {
            return Err(IdentityError::Invalid);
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
    Invalid,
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
