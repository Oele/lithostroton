//! Checks Lithostroton with clients written by others:
//!
//! - matrix-rust-sdk's OAuth client: discovery, dynamic registration, the authorization code
//!   grant and the device authorization grant of RFC 8628, each with a refresh and logout
//!   (revocation);
//! - the `oauth2` crate: the device authorization grant with its polling, a refresh, and
//!   revocation;
//! - with the cargo feature `qr`: sign-in with a QR code between two matrix-sdk clients, over
//!   the rendezvous of MSC4388 and of MSC4108, both ways round (see `qr.rs`). In the lab
//!   always; against a homeserver only with `--qr`.
//!
//! The browser's part (sign in, consent, entering the device's code) is done over HTTP by
//! this program, as a browser would.
//!
//! Without arguments it starts Lithostroton in this process, with an in-memory homeserver, on
//! https://127.0.0.1:39401 with a certificate made for the run. With `--homeserver URL --user
//! NAME --password PASSWORD` it runs against a homeserver that embeds Lithostroton.
//!
//! **`--qr` gives the account new cross-signing keys.** The QR check's existing device
//! bootstraps cross-signing, which replaces the account's identity: other users and the
//! account's other devices lose the verification they had. It is meant for a throwaway account
//! on a throwaway server, one that has no cross-signing keys yet; on an account that has them,
//! the check stops before it changes anything.
//!
//! ```sh
//! cargo run -p lithostroton-sdk-check
//! cargo run -p lithostroton-sdk-check --features qr
//! cargo run -p lithostroton-sdk-check -- --homeserver https://matrix.example.org --user alice --password ...
//! # a throwaway account only: it gets new cross-signing keys
//! cargo run -p lithostroton-sdk-check --features qr -- --homeserver https://matrix.example.org --user throwaway --password ... --qr
//! ```

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Json, Router,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::get,
};
use lithostroton::{Config, Embedded, MemoryStore, testing::MemoryHost};
use matrix_sdk::{
    Client,
    authentication::oauth::{
        ClientRegistrationData,
        registration::{ApplicationType, ClientMetadata, Localized, OAuthGrantType},
    },
    utils::UrlOrQuery,
};
use oauth2::{
    AuthType, ClientId, DeviceAuthorizationUrl, RefreshToken, RevocationUrl, Scope,
    StandardDeviceAuthorizationResponse, StandardRevocableToken, TokenResponse, TokenUrl,
    basic::BasicClient,
};
use serde_json::{Value, json};
use url::Url;

#[cfg(feature = "qr")]
mod qr;

const LAB_ADDR: &str = "127.0.0.1:39401";
const LAB_USER: &str = "alice";
const LAB_PASSWORD: &str = "a password for the sdk check";

const USAGE: &str = "\
Checks Lithostroton with matrix-rust-sdk's OAuth client and the oauth2 crate.

usage:
  lithostroton-sdk-check
      the lab: Lithostroton in this process, on https://127.0.0.1:39401
  lithostroton-sdk-check --homeserver URL --user NAME --password PASSWORD [--qr]
      a homeserver that embeds Lithostroton
  lithostroton-sdk-check --lab-as-external [--qr]
      the lab, checked the way --homeserver checks a homeserver (to try that path)

  --qr  also against --homeserver: sign-in with a QR code between two matrix-sdk
        clients, over MSC4388 and MSC4108. Needs the cargo feature qr.
        WARNING: it gives the account NEW CROSS-SIGNING KEYS. Use it only with a
        throwaway account on a throwaway server, one that has no cross-signing keys
        yet; on an account that has them, the check stops before changing anything.
        Without --qr, the QR check runs only in the lab.

  cargo run -p lithostroton-sdk-check --features qr -- \\
      --homeserver https://matrix.example.org --user throwaway --password ... --qr
";

/// The certificate of the servers this run starts on 127.0.0.1 (the lab, and the QR check's
/// forwarder), made for the run. Its clients trust it, besides the usual roots.
static LOCAL_CERT: OnceLock<LocalCert> = OnceLock::new();

struct LocalCert {
    der: Vec<u8>,
    pem: String,
    key_pem: String,
}

/// The run's certificate for 127.0.0.1, made on first use.
fn local_cert() -> Result<&'static LocalCert> {
    if LOCAL_CERT.get().is_none() {
        let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        let _ = LOCAL_CERT.set(LocalCert {
            der: made.cert.der().to_vec(),
            pem: made.cert.pem(),
            key_pem: made.signing_key.serialize_pem(),
        });
    }
    LOCAL_CERT.get().context("no certificate for the run")
}

/// Serves `app` over https, with the run's certificate, on a listener bound already.
async fn serve_local(listener: std::net::TcpListener, app: Router) -> Result<()> {
    let cert = local_cert()?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_pem(
        cert.pem.clone().into_bytes(),
        cert.key_pem.clone().into_bytes(),
    )
    .await?;
    listener.set_nonblocking(true)?;
    let server = axum_server::from_tcp_rustls(listener, tls)?;
    tokio::spawn(server.serve(app.into_make_service_with_connect_info::<SocketAddr>()));
    Ok(())
}

/// An HTTP client that does not follow redirects and trusts the run's certificate.
fn http_client() -> Result<reqwest::Client> {
    let mut b = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none());
    if let Some(cert) = LOCAL_CERT.get() {
        b = b.add_root_certificate(reqwest::Certificate::from_der(&cert.der)?);
    }
    Ok(b.build()?)
}

/// The command line.
#[derive(Default)]
struct Args {
    homeserver: Option<String>,
    user: Option<String>,
    password: Option<String>,
    /// The QR check against a homeserver too.
    qr: bool,
    /// The lab, checked as an external homeserver.
    lab_as_external: bool,
    help: bool,
}

impl Args {
    fn parse(mut args: impl Iterator<Item = String>) -> Result<Args> {
        let mut parsed = Args::default();
        while let Some(arg) = args.next() {
            let mut value = |what: &str| args.next().with_context(|| format!("{arg} needs {what}"));
            match arg.as_str() {
                "--homeserver" => parsed.homeserver = Some(value("a URL")?),
                "--user" => parsed.user = Some(value("a user name")?),
                "--password" => parsed.password = Some(value("a password")?),
                "--qr" => parsed.qr = true,
                "--lab-as-external" => parsed.lab_as_external = true,
                "-h" | "--help" => parsed.help = true,
                other => bail!("unknown argument {other}\n\n{USAGE}"),
            }
        }
        if parsed.help {
            return Ok(parsed);
        }
        if parsed.qr && !cfg!(feature = "qr") {
            bail!(
                "--qr needs the cargo feature qr: \
                 cargo run -p lithostroton-sdk-check --features qr -- ... --qr"
            );
        }
        if parsed.lab_as_external && parsed.homeserver.is_some() {
            bail!("--lab-as-external and --homeserver exclude each other");
        }
        Ok(parsed)
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // matrix-sdk logs every error answer, the expected ones too (a device looked up before it
    // exists): the checks report what fails
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| {
                "warn,lithostroton=info,matrix_sdk::http_client=off,matrix_sdk::event_cache=error"
                    .into()
            }),
        )
        .init();

    let args = Args::parse(std::env::args().skip(1))?;
    if args.help {
        print!("{USAGE}");
        return Ok(());
    }
    // the lab proper switches its MSC4388 endpoints off for the QR check's MSC4108 runs;
    // checked as an external homeserver, it is left alone, as a homeserver would be
    let lab = args.homeserver.is_none() && !args.lab_as_external;
    let _lab_server = match args.homeserver {
        None => Some(start_lab(lab).await?),
        Some(_) => None,
    };
    let (homeserver, user, password) = match args.homeserver {
        Some(hs) => (
            hs,
            args.user.context("--user is needed with --homeserver")?,
            args.password
                .context("--password is needed with --homeserver")?,
        ),
        None => (
            format!("https://{LAB_ADDR}"),
            LAB_USER.to_owned(),
            LAB_PASSWORD.to_owned(),
        ),
    };

    println!("homeserver {homeserver}");
    if args.lab_as_external {
        println!("    the lab, checked as an external homeserver");
    }
    authorization_code_with_matrix_sdk(&homeserver, &user, &password)
        .await
        .context("matrix-sdk: authorization code grant")?;
    println!("ok  matrix-sdk: register, authorization code, whoami, refresh, logout");
    device_code_with_matrix_sdk(&homeserver, &user, &password)
        .await
        .context("matrix-sdk: device authorization grant")?;
    println!("ok  matrix-sdk: device code, whoami, refresh, logout");
    device_grant_with_oauth2(&homeserver, &user, &password)
        .await
        .context("oauth2: device authorization grant")?;
    println!("ok  oauth2: register, device grant, whoami, refresh, revoke");
    #[cfg(feature = "qr")]
    if lab || args.qr {
        qr::logins(&homeserver, &user, &password, lab)
            .await
            .context("matrix-sdk: sign-in with a QR code")?;
    } else {
        println!(
            "--  matrix-sdk: QR login skipped against an external homeserver: it gives the \
             account new cross-signing keys (--qr runs it, for a throwaway account)"
        );
    }
    println!("all checks passed");
    Ok(())
}

// ---- the lab: Lithostroton and the few homeserver endpoints the clients call ----

/// Starts the lab, which serves until the returned Lithostroton is dropped; with
/// `msc4388_switch`, the QR check can switch its MSC4388 endpoints off.
async fn start_lab(msc4388_switch: bool) -> Result<Embedded> {
    let host = Arc::new(MemoryHost::new(
        "lab.invalid",
        lithostroton::Clock::system(),
    ));
    host.add_user(LAB_USER, LAB_PASSWORD);
    let issuer: Url = format!("https://{LAB_ADDR}/_lithostroton/").parse()?;
    let oauth = Embedded::start(
        Config::new(issuer, "lab.invalid"),
        host.clone(),
        Arc::new(MemoryStore::new()),
    )
    .await?;
    let metadata = oauth.metadata();
    #[cfg(feature = "qr")]
    let qr_routes = qr::lab_routes(host.clone());
    // the rendezvous of sign-in with a QR code, at its Client-Server API paths
    let rendezvous = oauth.client_router();
    #[cfg(feature = "qr")]
    let rendezvous = if msc4388_switch {
        rendezvous.layer(axum::middleware::from_fn(qr::msc4388_switch))
    } else {
        rendezvous
    };
    #[cfg(not(feature = "qr"))]
    let _ = msc4388_switch;
    let app = Router::new()
        .nest("/_lithostroton", oauth.router())
        .merge(rendezvous)
        .route(
            "/_matrix/client/versions",
            get(|| async {
                Json(json!({
                    "versions": ["v1.15", "v1.18", "v1.19"],
                    "unstable_features": { "org.matrix.msc4108": true },
                }))
            }),
        )
        .route(
            "/_matrix/client/v1/auth_metadata",
            get(move || {
                let m = metadata.clone();
                async move { Json(m) }
            }),
        )
        .route(
            "/_matrix/client/v3/account/whoami",
            get(move |headers: HeaderMap| whoami(host.clone(), headers)),
        );
    #[cfg(feature = "qr")]
    let app = app.merge(qr_routes);
    let app = app.fallback(|uri: axum::http::Uri| async move {
        eprintln!("lab: no route for {uri}");
        (
            StatusCode::NOT_FOUND,
            Json(json!({ "errcode": "M_UNRECOGNIZED", "error": "Unrecognized request" })),
        )
    });
    // bind first, so that a taken port fails here
    let listener =
        std::net::TcpListener::bind(LAB_ADDR).with_context(|| format!("binding {LAB_ADDR}"))?;
    serve_local(listener, app).await?;
    Ok(oauth)
}

/// The user and device of the request's access token.
fn session(host: &MemoryHost, headers: &HeaderMap) -> Option<(String, String)> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .and_then(|t| host.whoami(t))
}

fn unknown_token() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({
            "errcode": "M_UNKNOWN_TOKEN",
            "error": "Unknown access token",
            "soft_logout": false,
        })),
    )
        .into_response()
}

async fn whoami(host: Arc<MemoryHost>, headers: HeaderMap) -> Response {
    match session(&host, &headers) {
        Some((user_id, device_id)) => {
            Json(json!({ "user_id": user_id, "device_id": device_id })).into_response()
        }
        None => unknown_token(),
    }
}

// ---- a browser ----

struct Browser {
    http: reqwest::Client,
    cookies: HashMap<String, String>,
}

struct Page {
    status: StatusCode,
    location: Option<String>,
    body: String,
}

impl Browser {
    fn new() -> Result<Browser> {
        Ok(Browser {
            http: http_client()?,
            cookies: HashMap::new(),
        })
    }

    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    async fn finish(&mut self, resp: reqwest::Response) -> Result<Page> {
        for v in resp.headers().get_all("set-cookie") {
            let v = v.to_str()?;
            let (pair, attrs) = v.split_once(';').unwrap_or((v, ""));
            let (name, value) = pair.split_once('=').context("a cookie without =")?;
            if attrs.contains("Max-Age=0") || value.is_empty() {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        let status = StatusCode::from_u16(resp.status().as_u16())?;
        let location = resp
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        Ok(Page {
            status,
            location,
            body: resp.text().await?,
        })
    }

    async fn get(&mut self, url: &Url) -> Result<Page> {
        let resp = self
            .http
            .get(url.clone())
            .header("cookie", self.cookie_header())
            .send()
            .await?;
        self.finish(resp).await
    }

    async fn post(&mut self, url: &Url, fields: &[(&str, &str)]) -> Result<Page> {
        let body = {
            let mut ser = form_urlencoded::Serializer::new(String::new());
            for (k, v) in fields {
                ser.append_pair(k, v);
            }
            ser.finish()
        };
        let resp = self
            .http
            .post(url.clone())
            .header("cookie", self.cookie_header())
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", url.origin().ascii_serialization())
            .body(body)
            .send()
            .await?;
        self.finish(resp).await
    }

    /// Follows a redirect of Lithostroton's: a path, relative to `base`.
    fn follow(base: &Url, page: &Page) -> Result<Url> {
        let loc = page
            .location
            .as_deref()
            .ok_or_else(|| anyhow!("expected a redirect, got {}: {}", page.status, page.body))?;
        Ok(base.join(loc)?)
    }

    /// Signs in on a sign-in page; returns where it sends the browser.
    async fn sign_in(&mut self, login: &Url, user: &str, password: &str) -> Result<Url> {
        let page = self.get(login).await?;
        ensure!(
            page.status == StatusCode::OK,
            "sign-in page: {}",
            page.status
        );
        let csrf = hidden(&page.body, "csrf", None)?;
        let next = hidden(&page.body, "next", None)?;
        let action = login.join("login")?;
        let r = self
            .post(
                &action,
                &[
                    ("csrf", &csrf),
                    ("next", &next),
                    ("username", user),
                    ("password", password),
                ],
            )
            .await?;
        ensure!(
            r.status == StatusCode::SEE_OTHER,
            "signing in: {} {}",
            r.status,
            r.body
        );
        Browser::follow(login, &r)
    }

    /// Opens an authorization URL, signs in, allows; returns the redirect to the client.
    async fn authorize(&mut self, auth_url: &Url, user: &str, password: &str) -> Result<Url> {
        let r = self.get(auth_url).await?;
        let mut next = Browser::follow(auth_url, &r)?;
        if next.path().ends_with("/login") {
            next = self.sign_in(&next, user, password).await?;
        }
        let consent = self.get(&next).await?;
        ensure!(
            consent.status == StatusCode::OK,
            "consent page: {} {}",
            consent.status,
            consent.body
        );
        let action = next.join("consent")?;
        let form_marker = format!("action=\"{}\"", action.path());
        let csrf = hidden(&consent.body, "csrf", Some(&form_marker))?;
        let req = hidden(&consent.body, "req", Some(&form_marker))?;
        let r = self
            .post(
                &action,
                &[("csrf", &csrf), ("req", &req), ("action", "allow")],
            )
            .await?;
        let loc = r
            .location
            .ok_or_else(|| anyhow!("consent answered {}: {}", r.status, r.body))?;
        Ok(Url::parse(&loc)?)
    }

    /// Opens a device's verification URI, signs in, allows.
    async fn allow_device(&mut self, uri: &Url, user: &str, password: &str) -> Result<()> {
        let r = self.get(uri).await?;
        let page_url = if r.status == StatusCode::SEE_OTHER {
            let login = Browser::follow(uri, &r)?;
            self.sign_in(&login, user, password).await?
        } else {
            uri.clone()
        };
        let page = self.get(&page_url).await?;
        ensure!(
            page.status == StatusCode::OK,
            "device page: {} {}",
            page.status,
            page.body
        );
        let action = page_url.join("link")?;
        let marker = format!("action=\"{}\"", action.path());
        let csrf = hidden(&page.body, "csrf", Some(&marker))?;
        let code = hidden(&page.body, "code", Some(&marker))?;
        let r = self
            .post(
                &action,
                &[("csrf", &csrf), ("code", &code), ("action", "allow")],
            )
            .await?;
        ensure!(
            r.status == StatusCode::OK,
            "allowing the device: {} {}",
            r.status,
            r.body
        );
        Ok(())
    }
}

/// The value of a hidden field, the first after `after` if given.
fn hidden(html: &str, name: &str, after: Option<&str>) -> Result<String> {
    let html = match after {
        Some(marker) => html
            .split_once(marker)
            .map(|(_, rest)| rest)
            .ok_or_else(|| anyhow!("no {marker} on the page"))?,
        None => html,
    };
    let needle = format!("name=\"{name}\" value=\"");
    let start = html
        .find(&needle)
        .ok_or_else(|| anyhow!("no hidden field {name}"))?
        + needle.len();
    let end = html[start..].find('"').context("unterminated value")? + start;
    Ok(html[start..end].replace("&amp;", "&"))
}

// ---- matrix-sdk ----

/// A matrix-sdk client of `homeserver` that trusts the run's certificate.
async fn sdk_client(homeserver: &str) -> Result<Client> {
    let mut builder = Client::builder().homeserver_url(homeserver);
    if let Some(cert) = LOCAL_CERT.get() {
        builder = builder.add_root_certificates(vec![reqwest::Certificate::from_der(&cert.der)?]);
    }
    Ok(builder.build().await?)
}

/// The registration of a native client with these grant types.
fn sdk_registration(
    name: &str,
    grant_types: Vec<OAuthGrantType>,
) -> Result<ClientRegistrationData> {
    let mut client_metadata = ClientMetadata::new(
        ApplicationType::Native,
        grant_types,
        Localized::new("https://lithostroton.invalid/".parse()?, []),
    );
    client_metadata.client_name = Some(Localized::new(name.to_owned(), []));
    Ok(ruma::serde::Raw::new(&client_metadata)?.into())
}

/// After a login: whoami, a refresh, whoami again, and logout, after which the access token
/// no longer works.
async fn sdk_session(client: &Client, homeserver: &str) -> Result<()> {
    let user_id = client
        .user_id()
        .context("no user ID after login")?
        .to_owned();
    let device_id = client
        .device_id()
        .context("no device ID after login")?
        .to_owned();
    println!("    signed in as {user_id}, device {device_id}");
    let me = client.whoami().await?;
    ensure!(me.user_id == user_id, "whoami says {}", me.user_id);
    ensure!(
        me.device_id.as_deref() == Some(&*device_id),
        "whoami says device {:?}",
        me.device_id
    );

    let oauth = client.oauth();
    let before = client.access_token().context("no access token")?;
    oauth.refresh_access_token().await?;
    let after = client
        .access_token()
        .context("no access token after refresh")?;
    ensure!(
        before != after,
        "the refresh did not change the access token"
    );
    client.whoami().await.context("whoami after the refresh")?;

    oauth.logout().await?;
    let status = http_client()?
        .get(format!("{homeserver}/_matrix/client/v3/account/whoami"))
        .bearer_auth(&after)
        .send()
        .await?
        .status();
    ensure!(
        status.as_u16() == 401,
        "the access token still works after logout: {status}"
    );
    Ok(())
}

async fn authorization_code_with_matrix_sdk(
    homeserver: &str,
    user: &str,
    password: &str,
) -> Result<()> {
    let client = sdk_client(homeserver).await?;
    let oauth = client.oauth();
    let metadata = oauth.server_metadata().await?;
    println!("    issuer {}", metadata.issuer);

    let redirect: Url = "http://127.0.0.1/callback".parse()?;
    let registration = sdk_registration(
        "lithostroton sdk check",
        vec![OAuthGrantType::AuthorizationCode {
            redirect_uris: vec![redirect.clone()],
        }],
    )?;
    let data = oauth
        .login(redirect, None, Some(registration), None)
        .build()
        .await?;
    // the browser
    let mut browser = Browser::new()?;
    let back = browser.authorize(&data.url, user, password).await?;
    ensure!(back.port().is_some() || back.host_str() == Some("127.0.0.1"));
    oauth.finish_login(UrlOrQuery::Url(back)).await?;
    sdk_session(&client, homeserver).await
}

async fn device_code_with_matrix_sdk(homeserver: &str, user: &str, password: &str) -> Result<()> {
    let client = sdk_client(homeserver).await?;
    sdk_device_code_login(&client, &mut Browser::new()?, user, password).await?;
    sdk_session(&client, homeserver).await
}

/// Signs `client` in with the device authorization grant, the user allowing it in `browser`.
async fn sdk_device_code_login(
    client: &Client,
    browser: &mut Browser,
    user: &str,
    password: &str,
) -> Result<()> {
    let registration = sdk_registration(
        "lithostroton sdk device check",
        vec![OAuthGrantType::DeviceCode],
    )?;
    let login = client
        .oauth()
        .login_with_device_code(None, Some(registration), None)
        .await?;
    println!(
        "    user code {} at {}",
        login.user_code(),
        login.verification_uri()
    );
    let expected_device = login.device_id().to_owned();
    let complete = login
        .verification_uri_complete()
        .context("no verification_uri_complete")?
        .clone();
    // the user, in a browser, meanwhile
    let approve = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        browser.allow_device(&complete, user, password).await
    };
    tokio::try_join!(
        async { login.finish().await.map_err(anyhow::Error::from) },
        approve
    )?;
    ensure!(
        client.device_id() == Some(&*expected_device),
        "signed in with device {:?}, not {expected_device}",
        client.device_id()
    );
    Ok(())
}

// ---- the oauth2 crate: device authorization grant ----

async fn device_grant_with_oauth2(homeserver: &str, user: &str, password: &str) -> Result<()> {
    let http = http_client()?;
    let metadata: Value = serde_json::from_str(
        &http
            .get(format!("{homeserver}/_matrix/client/v1/auth_metadata"))
            .send()
            .await?
            .text()
            .await?,
    )?;
    let endpoint = |name: &str| -> Result<String> {
        metadata[name]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("no {name} in the metadata"))
    };

    // dynamic registration of a device-only client
    let registered: Value = serde_json::from_str(
        &http
            .post(endpoint("registration_endpoint")?)
            .header("content-type", "application/json")
            .body(
                json!({
                    "client_name": "lithostroton device check",
                    "client_uri": "https://lithostroton.invalid/",
                    "application_type": "native",
                    "grant_types": [
                        "urn:ietf:params:oauth:grant-type:device_code",
                        "refresh_token",
                    ],
                    "token_endpoint_auth_method": "none",
                })
                .to_string(),
            )
            .send()
            .await?
            .text()
            .await?,
    )?;
    let client_id = registered["client_id"]
        .as_str()
        .ok_or_else(|| anyhow!("registration failed: {registered}"))?;

    let oauth = BasicClient::new(ClientId::new(client_id.to_owned()))
        .set_auth_type(AuthType::RequestBody)
        .set_token_uri(TokenUrl::new(endpoint("token_endpoint")?)?)
        .set_device_authorization_url(DeviceAuthorizationUrl::new(endpoint(
            "device_authorization_endpoint",
        )?)?)
        .set_revocation_url(RevocationUrl::new(endpoint("revocation_endpoint")?)?);
    let client = oauth2_reqwest::ReqwestClient::from(http.clone());

    let device_id = "SDKCHECKDEV";
    let details: StandardDeviceAuthorizationResponse = oauth
        .exchange_device_code()
        .add_scope(Scope::new("urn:matrix:client:api:*".into()))
        .add_scope(Scope::new(format!("urn:matrix:client:device:{device_id}")))
        .request_async(&client)
        .await
        .map_err(|e| anyhow!("device authorization: {e:?}"))?;
    println!(
        "    user code {} at {}",
        details.user_code().secret(),
        details.verification_uri().as_str()
    );

    // the user, in a browser, meanwhile
    let complete = details
        .verification_uri_complete()
        .map(|u| u.secret().clone())
        .context("no verification_uri_complete")?;
    let (user, password) = (user.to_owned(), password.to_owned());
    let approval = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut browser = Browser::new()?;
        browser
            .allow_device(&Url::parse(&complete)?, &user, &password)
            .await
    });

    let token = oauth
        .exchange_device_access_token(&details)
        .request_async(&client, tokio::time::sleep, Some(Duration::from_secs(120)))
        .await
        .map_err(|e| anyhow!("device token: {e:?}"))?;
    approval.await??;

    let whoami = |access: String| {
        let http = http.clone();
        let url = format!("{homeserver}/_matrix/client/v3/account/whoami");
        async move {
            let r = http.get(url).bearer_auth(access).send().await?;
            let status = r.status().as_u16();
            let body: Value = serde_json::from_str(&r.text().await?).unwrap_or(Value::Null);
            anyhow::Ok((status, body))
        }
    };
    let (status, me) = whoami(token.access_token().secret().clone()).await?;
    ensure!(status == 200, "whoami: {status} {me}");
    ensure!(me["device_id"] == device_id, "whoami device: {me}");
    println!("    device signed in as {}", me["user_id"]);

    let refresh = token.refresh_token().context("no refresh token")?;
    let refreshed = oauth
        .exchange_refresh_token(&RefreshToken::new(refresh.secret().clone()))
        .request_async(&client)
        .await
        .map_err(|e| anyhow!("refresh: {e:?}"))?;
    let access = refreshed.access_token().secret().clone();
    let (status, _) = whoami(access.clone()).await?;
    ensure!(status == 200, "whoami after the refresh: {status}");

    oauth
        .revoke_token(StandardRevocableToken::AccessToken(
            refreshed.access_token().clone(),
        ))
        .map_err(|e| anyhow!("{e:?}"))?
        .request_async(&client)
        .await
        .map_err(|e| anyhow!("revoke: {e:?}"))?;
    let (status, _) = whoami(access).await?;
    if status != 401 {
        bail!("the access token still works after revocation: {status}");
    }
    Ok(())
}
