//! Sign-in with a QR code between two matrix-sdk clients: an existing device, signed in with
//! the device code and holding the cross-signing keys, grants a sign-in to a new device. They
//! talk through Lithostroton's rendezvous; the new device signs in with Lithostroton's device
//! authorization grant, which the user allows in the existing device's browser; the existing
//! device then hands over its secrets.
//!
//! It goes both ways round (the new device shows the code, then the existing one), over
//! MSC4388 and then over MSC4108: the lab answers the MSC4388 endpoints as a homeserver without
//! them for the MSC4108 run, so that the SDK falls back to MSC4108 as it would there.
//!
//! Only in the lab: on a real homeserver, the existing device would give the account new
//! cross-signing keys.

use std::{
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use anyhow::{Context, Result, anyhow, bail, ensure};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use futures_util::{Stream, StreamExt};
use lithostroton::testing::MemoryHost;
use matrix_sdk::{
    Client,
    authentication::oauth::{
        ClientRegistrationData,
        qrcode::{
            GeneratedQrProgress, GrantLoginProgress, LoginProgress, QrCodeData, QrCodeIntentData,
            QrCodeLoginSupport, QrProgress,
        },
        registration::OAuthGrantType,
    },
};
use serde_json::json;
use tokio::task::JoinHandle;

use crate::{
    Browser, sdk_client, sdk_device_code_login, sdk_registration, sdk_session, session,
    unknown_token,
};

/// How long a sign-in may go without progress.
const STALL: Duration = Duration::from_secs(60);

/// Whether the lab serves MSC4388. Off, its endpoints answer as on a homeserver without them.
static MSC4388_SERVED: AtomicBool = AtomicBool::new(true);

pub async fn logins(homeserver: &str, user: &str, password: &str) -> Result<()> {
    let mut browser = Browser::new()?;
    let existing = sdk_client(homeserver).await?;
    sdk_device_code_login(&existing, &mut browser, user, password).await?;
    let encryption = existing.encryption();
    encryption.wait_for_e2ee_initialization_tasks().await;
    encryption.bootstrap_cross_signing(None).await?;
    ensure!(
        cross_signing_complete(&existing).await,
        "the existing device has no cross-signing keys"
    );
    println!(
        "    existing device {}, with cross-signing keys",
        existing.device_id().context("no device ID")?
    );
    let support = existing.oauth().check_qr_grant_login_support().await?;
    ensure!(
        support == QrCodeLoginSupport::ScanAndGenerate,
        "the existing device may grant: {support:?}"
    );
    for msc4388 in [true, false] {
        MSC4388_SERVED.store(msc4388, Ordering::Relaxed);
        for new_shows in [true, false] {
            let new = sdk_client(homeserver).await?;
            let support = new.oauth().check_qr_login_support().await?;
            ensure!(
                support == QrCodeLoginSupport::ScanAndGenerate,
                "the new device may sign in: {support:?}"
            );
            let mut pair = Pair {
                existing: &existing,
                new: &new,
                browser: &mut browser,
                user,
                password,
                msc4388,
            };
            let shown_by = if new_shows { "new" } else { "existing" };
            let variant = if new_shows {
                pair.code_on_new_device().await
            } else {
                pair.code_on_existing_device().await
            }
            .with_context(|| format!("the code shown by the {shown_by} device"))?;
            ensure!(
                cross_signing_complete(&new).await,
                "the new device did not get the cross-signing keys"
            );
            sdk_session(&new, homeserver).await?;
            println!(
                "ok  matrix-sdk: QR login over {variant}, code on the {shown_by} device: \
                 rendezvous, device grant, secrets, whoami, refresh, logout"
            );
        }
    }
    MSC4388_SERVED.store(true, Ordering::Relaxed);
    existing.oauth().logout().await?;
    Ok(())
}

async fn cross_signing_complete(client: &Client) -> bool {
    let status = client.encryption().cross_signing_status().await;
    status.is_some_and(|s| s.is_complete())
}

/// The two devices of a sign-in, and the user with the existing device's browser.
struct Pair<'a> {
    existing: &'a Client,
    new: &'a Client,
    browser: &'a mut Browser,
    user: &'a str,
    password: &'a str,
    /// Whether the SDK should choose MSC4388 rather than MSC4108.
    msc4388: bool,
}

impl Pair<'_> {
    /// The new device shows the QR code and the existing device scans it. Returns the
    /// variant.
    async fn code_on_new_device(&mut self) -> Result<&'static str> {
        let registration = qr_registration()?;
        let login = self
            .new
            .oauth()
            .login_with_qr_code(Some(&registration))
            .generate();
        let mut login_progress = login.subscribe_to_progress();
        let login = Some(tokio::spawn(async move { Ok(login.await?) }));
        let mut grant = None;
        let driven = tokio::time::timeout(STALL, async {
            let qr = next(&mut login_progress, "the QR code", |p| match p {
                LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                    Some(qr)
                }
                _ => None,
            })
            .await?;
            let (qr, variant) = scan(&qr, self.msc4388)?;
            let scanned = self.existing.oauth().grant_login_with_qr_code().scan(&qr);
            let mut grant_progress = scanned.subscribe_to_progress();
            grant = Some(tokio::spawn(async move { Ok(scanned.await?) }));
            let check_code = next(&mut grant_progress, "the check code", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                    Some(check_code)
                }
                _ => None,
            })
            .await?;
            let prompt = next(&mut login_progress, "the check code prompt", |p| match p {
                LoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(s)) => {
                    Some(s)
                }
                _ => None,
            })
            .await?;
            prompt.send(check_code).await?;
            self.consent(&mut grant_progress).await?;
            Ok(variant)
        })
        .await;
        outcome(
            driven,
            [("the new device", login), ("the existing device", grant)],
        )
        .await
    }

    /// The existing device shows the QR code and the new device scans it. Returns the
    /// variant.
    async fn code_on_existing_device(&mut self) -> Result<&'static str> {
        let generated = self.existing.oauth().grant_login_with_qr_code().generate();
        let mut grant_progress = generated.subscribe_to_progress();
        let grant = Some(tokio::spawn(async move { Ok(generated.await?) }));
        let mut login = None;
        let driven = tokio::time::timeout(STALL, async {
            let qr = next(&mut grant_progress, "the QR code", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrReady(qr)) => {
                    Some(qr)
                }
                _ => None,
            })
            .await?;
            let (qr, variant) = scan(&qr, self.msc4388)?;
            let registration = qr_registration()?;
            let scanned = self
                .new
                .oauth()
                .login_with_qr_code(Some(&registration))
                .scan(&qr);
            let mut login_progress = scanned.subscribe_to_progress();
            login = Some(tokio::spawn(async move { Ok(scanned.await?) }));
            let check_code = next(&mut login_progress, "the check code", |p| match p {
                LoginProgress::EstablishingSecureChannel(QrProgress { check_code }) => {
                    Some(check_code)
                }
                _ => None,
            })
            .await?;
            let prompt = next(&mut grant_progress, "the check code prompt", |p| match p {
                GrantLoginProgress::EstablishingSecureChannel(GeneratedQrProgress::QrScanned(
                    s,
                )) => Some(s),
                _ => None,
            })
            .await?;
            prompt.send(check_code).await?;
            self.consent(&mut grant_progress).await?;
            Ok(variant)
        })
        .await;
        outcome(
            driven,
            [("the new device", login), ("the existing device", grant)],
        )
        .await
    }

    /// The user allows the new device at the verification URI, in the existing device's
    /// browser, which is signed in already, and tells the existing device to go on.
    async fn consent<Q>(
        &mut self,
        progress: &mut (impl Stream<Item = GrantLoginProgress<Q>> + Unpin),
    ) -> Result<()> {
        let (uri, go_on) = next(progress, "the verification URI", |p| match p {
            GrantLoginProgress::WaitingForAuth {
                verification_uri,
                continuation_sender,
            } => Some((verification_uri, continuation_sender)),
            _ => None,
        })
        .await?;
        self.browser
            .allow_device(&uri, self.user, self.password)
            .await?;
        go_on.confirm().await?;
        Ok(())
    }
}

fn qr_registration() -> Result<ClientRegistrationData> {
    sdk_registration(
        "lithostroton sdk qr check",
        vec![OAuthGrantType::DeviceCode],
    )
}

/// The QR code as the other device's camera reads it, through its encoding.
fn scan(qr: &QrCodeData, msc4388: bool) -> Result<(QrCodeData, &'static str)> {
    let read = QrCodeData::from_bytes(&qr.to_bytes())?;
    let chosen = matches!(read.intent_data(), QrCodeIntentData::Msc4388 { .. });
    ensure!(chosen == msc4388, "the SDK chose the other variant");
    Ok((read, if msc4388 { "MSC4388" } else { "MSC4108" }))
}

/// The next progress update that `pick` takes.
async fn next<P, T>(
    progress: &mut (impl Stream<Item = P> + Unpin),
    what: &str,
    pick: impl Fn(P) -> Option<T>,
) -> Result<T> {
    while let Some(p) = progress.next().await {
        if let Some(t) = pick(p) {
            return Ok(t);
        }
    }
    bail!("the progress ended before {what}")
}

/// What came of a sign-in: a device's own error first, as it says the most, then the driver's.
async fn outcome<T>(
    driven: Result<Result<T>, tokio::time::error::Elapsed>,
    devices: [(&'static str, Option<JoinHandle<Result<()>>>); 2],
) -> Result<T> {
    let driven = driven.unwrap_or_else(|_| Err(anyhow!("no progress for {STALL:?}")));
    for (who, task) in devices {
        let Some(mut task) = task else { continue };
        if driven.is_err() {
            // a device that is still waiting has nothing to say
            task.abort();
        }
        match tokio::time::timeout(STALL, &mut task).await {
            Ok(Ok(r)) => r.context(who)?,
            Ok(Err(e)) if e.is_cancelled() => {}
            Ok(Err(e)) => return Err(e).context(who),
            Err(_) => {
                task.abort();
                bail!("{who}: no progress for {STALL:?}");
            }
        }
    }
    driven
}

// ---- the lab ----

/// Answers the MSC4388 endpoints as a homeserver without them, while MSC4388 is switched off.
pub async fn msc4388_switch(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let msc4388 = path.starts_with("/_matrix/client/v1/rendezvous")
        || path.starts_with("/_matrix/client/unstable/io.element.msc4388/");
    if msc4388 && !MSC4388_SERVED.load(Ordering::Relaxed) {
        return unrecognized();
    }
    next.run(req).await
}

fn unrecognized() -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "errcode": "M_UNRECOGNIZED", "error": "Unrecognized request" })),
    )
        .into_response()
}

/// What sign-in with a QR code needs of the homeserver besides Lithostroton: the devices,
/// which the existing device looks the new one up in, the end-to-end encryption keys, which
/// both devices upload and query, and the account data where the SDK looks for the secret
/// storage. The keys are taken and not kept, and there is no account data: the check is about
/// the sign-in, and the secrets go from device to device.
pub fn lab_routes(host: Arc<MemoryHost>) -> Router {
    let empty = || async { Json(json!({})) };
    Router::new()
        .route("/_matrix/client/v3/devices/{device_id}", get(device))
        .route(
            "/_matrix/client/v3/keys/upload",
            post(|| async { Json(json!({ "one_time_key_counts": {} })) }),
        )
        .route("/_matrix/client/v3/keys/query", post(empty))
        .route("/_matrix/client/v3/keys/device_signing/upload", post(empty))
        .route("/_matrix/client/v3/keys/signatures/upload", post(empty))
        .route(
            "/_matrix/client/v3/user/{user_id}/account_data/{kind}",
            get(|| async { not_found("No such account data") }),
        )
        .with_state(host)
}

async fn device(
    State(host): State<Arc<MemoryHost>>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
) -> Response {
    let Some((user_id, _)) = session(&host, &headers) else {
        return unknown_token();
    };
    if host.device_ids(&user_id).contains(&device_id) {
        Json(json!({ "device_id": device_id })).into_response()
    } else {
        not_found("No such device")
    }
}

fn not_found(error: &str) -> Response {
    (
        StatusCode::NOT_FOUND,
        Json(json!({ "errcode": "M_NOT_FOUND", "error": error })),
    )
        .into_response()
}
