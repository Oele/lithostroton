//! For tests and labs: a [`MemoryHost`] that keeps users, devices and tokens in memory and
//! follows the [`Host`] contract, a [`ManualClock`], and [`check_host`], a suite of checks
//! that a host implementation can run against itself.

mod admin;
mod email;
mod identities;
mod registration;

pub use identities::check_external_identities;

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime},
};

use async_trait::async_trait;

use crate::{
    clock::Clock,
    crypto,
    host::{
        AccountDeactivation, Availability, Device, Host, HostError, NewSession, NewUser, Session,
        TokenKind, TokenStatus, Tokens, User,
    },
};

/// A clock that stands still until moved.
#[derive(Clone)]
pub struct ManualClock(Arc<Mutex<SystemTime>>);

impl ManualClock {
    /// A clock at a fixed time in 2026.
    pub fn new() -> ManualClock {
        ManualClock(Arc::new(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_790_000_000),
        )))
    }

    pub fn advance(&self, by: Duration) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) += by;
    }

    pub fn clock(&self) -> Clock {
        let t = self.0.clone();
        Clock::from_fn(move || *t.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl Default for ManualClock {
    fn default() -> ManualClock {
        ManualClock::new()
    }
}

/// Not a [`User::credential_version`] of any host.
const NOT_A_VERSION: &str = "lithocheck-not-a-version";

struct UserRec {
    credential_version: String,
    password: String,
    display_name: Option<String>,
    deactivated: bool,
    wrong_passwords: usize,
}

impl UserRec {
    /// The user, if they may sign in.
    fn active(&self, user_id: &str) -> Option<User> {
        (!self.deactivated).then(|| User {
            user_id: user_id.to_owned(),
            display_name: self.display_name.clone(),
            credential_version: self.credential_version.clone(),
        })
    }
}

struct DeviceRec {
    display_name: Option<String>,
    client_id: Option<String>,
    scope: Option<String>,
    dehydrated: bool,
}

struct AccessRec {
    user_id: String,
    device_id: String,
    expires: SystemTime,
    /// The refresh token it was issued with.
    refresh: String,
}

struct RefreshRec {
    user_id: String,
    device_id: String,
    /// The refresh token this one replaced, which works until this one or its access token
    /// is used.
    prev: Option<String>,
    /// The token that replaced this one and has not been used yet.
    next: Option<String>,
    replaced: bool,
}

#[derive(Default)]
struct HostState {
    users: HashMap<String, UserRec>,
    devices: HashMap<(String, String), DeviceRec>,
    access: HashMap<String, AccessRec>,
    refresh: HashMap<String, RefreshRec>,
    cross_signing_resets: HashSet<String>,
    email: email::EmailState,
    external_identities: HashMap<(String, String), String>,
    invitations: HashMap<String, registration::Invitation>,
    accepted_terms: HashMap<String, (String, SystemTime)>,
    admin_grants: Option<HashSet<(String, String)>>,
}

impl HostState {
    fn revoke_devices(&mut self, user_id: &str) {
        self.devices.retain(|(u, _), _| u != user_id);
        self.access.retain(|_, a| a.user_id != user_id);
        self.refresh.retain(|_, r| r.user_id != user_id);
    }

    fn session(&self, user_id: &str, device_id: &str) -> Session {
        let d = self
            .devices
            .get(&(user_id.to_owned(), device_id.to_owned()));
        Session {
            user_id: user_id.to_owned(),
            device_id: device_id.to_owned(),
            client_id: d.and_then(|d| d.client_id.clone()),
            scope: d.and_then(|d| d.scope.clone()),
        }
    }

    fn drop_tokens(&mut self, user_id: &str, device_id: &str) {
        self.access
            .retain(|_, a| !(a.user_id == user_id && a.device_id == device_id));
        self.refresh
            .retain(|_, r| !(r.user_id == user_id && r.device_id == device_id));
    }

    /// `refresh` (or an access token issued with it) is in use: the token it replaced is
    /// replaced for good, with its access tokens.
    fn used(&mut self, refresh: &str) {
        let Some(prev) = self.refresh.get_mut(refresh).and_then(|r| r.prev.take()) else {
            return;
        };
        if let Some(p) = self.refresh.get_mut(&prev) {
            p.replaced = true;
            p.next = None;
        }
        self.access.retain(|_, a| a.refresh != prev);
    }

    /// Forgets a refresh token and the access tokens issued with it.
    fn drop_refresh(&mut self, refresh: &str) {
        self.refresh.remove(refresh);
        self.access.retain(|_, a| a.refresh != refresh);
    }
}

/// A [`Host`] in memory, for tests and labs. Passwords are kept as given; tokens are random.
pub struct MemoryHost {
    server_name: String,
    clock: Clock,
    access_ttl: Duration,
    email_enabled: AtomicBool,
    external_identities_enabled: AtomicBool,
    deactivation_enabled: AtomicBool,
    state: Mutex<HostState>,
}

impl MemoryHost {
    pub fn new(server_name: impl Into<String>, clock: Clock) -> MemoryHost {
        MemoryHost {
            server_name: server_name.into(),
            clock,
            access_ttl: Duration::from_secs(300),
            email_enabled: AtomicBool::new(false),
            external_identities_enabled: AtomicBool::new(false),
            deactivation_enabled: AtomicBool::new(true),
            state: Mutex::new(HostState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HostState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn user_id(&self, username: &str) -> String {
        let u = username.trim();
        if u.starts_with('@') {
            u.to_lowercase()
        } else {
            format!("@{}:{}", u.to_lowercase(), self.server_name)
        }
    }

    /// Adds a user, returns the user ID.
    pub fn add_user(&self, localpart: &str, password: &str) -> String {
        let id = self.user_id(localpart);
        let mut s = self.lock();
        s.email.invalidate_codes(&id);
        s.users.insert(
            id.clone(),
            UserRec {
                credential_version: crypto::random_id(),
                password: password.to_owned(),
                display_name: None,
                deactivated: false,
                wrong_passwords: 0,
            },
        );
        id
    }

    /// How many wrong passwords were checked for a user, as a host with a limit of its own
    /// would count them.
    pub fn wrong_passwords(&self, user_id: &str) -> usize {
        self.lock()
            .users
            .get(user_id)
            .map_or(0, |u| u.wrong_passwords)
    }

    /// Stops offering [`AccountDeactivation`] (offered by default).
    pub fn disable_account_deactivation(&self) {
        self.deactivation_enabled.store(false, Ordering::Relaxed);
    }

    /// Deactivates a user and ends their sessions.
    pub fn deactivate(&self, user_id: &str) {
        self.deactivate_user(user_id, false);
    }

    fn deactivate_user(&self, user_id: &str, erase: bool) {
        let mut s = self.lock();
        if let Some(u) = s.users.get_mut(user_id) {
            u.deactivated = true;
            u.password.clear();
            u.credential_version = crypto::random_id();
            if erase {
                u.display_name = None;
            }
        }
        s.revoke_devices(user_id);
        if let Some(grants) = &mut s.admin_grants {
            grants.retain(|(user, _)| user != user_id);
        }
        s.cross_signing_resets.remove(user_id);
        s.email.deactivate(user_id);
        s.external_identities.retain(|_, owner| owner != user_id);
        if erase {
            s.accepted_terms.remove(user_id);
        }
    }

    /// The session an access token authenticates, as the homeserver's token check would find
    /// it. Using an access token counts as using the refresh token it came with.
    pub fn whoami(&self, access_token: &str) -> Option<(String, String)> {
        let now = self.clock.now();
        let mut s = self.lock();
        let a = s.access.get(access_token).filter(|a| a.expires > now)?;
        let (user, device, refresh) = (a.user_id.clone(), a.device_id.clone(), a.refresh.clone());
        s.used(&refresh);
        Some((user, device))
    }

    /// The device IDs of a user.
    pub fn device_ids(&self, user_id: &str) -> Vec<String> {
        let mut ids: Vec<String> = self
            .lock()
            .devices
            .keys()
            .filter(|(u, _)| u == user_id)
            .map(|(_, d)| d.clone())
            .collect();
        ids.sort();
        ids
    }

    /// Gives the user a dehydrated device instead of the one they had, as an app does.
    pub fn set_dehydrated_device(&self, user_id: &str, device_id: &str) {
        let mut s = self.lock();
        s.devices.retain(|(u, _), d| u != user_id || !d.dehydrated);
        let device = DeviceRec {
            display_name: Some("Dehydrated device".to_owned()),
            client_id: None,
            scope: None,
            dehydrated: true,
        };
        s.devices
            .insert((user_id.to_owned(), device_id.to_owned()), device);
    }

    /// The display name of a device.
    pub fn device_display_name(&self, user_id: &str, device_id: &str) -> Option<String> {
        self.lock()
            .devices
            .get(&(user_id.to_owned(), device_id.to_owned()))
            .and_then(|d| d.display_name.clone())
    }

    pub fn display_name(&self, user_id: &str) -> Option<String> {
        self.lock()
            .users
            .get(user_id)
            .and_then(|u| u.display_name.clone())
    }

    pub fn cross_signing_reset_allowed(&self, user_id: &str) -> bool {
        self.lock().cross_signing_resets.contains(user_id)
    }

    fn open_session(&self, new: NewSession) -> Result<Tokens, HostError> {
        let mut s = self.lock();
        if crate::admin::requested(&new.scope) && !s.allows_admin(&new.user_id, &new.client_id) {
            return Err(HostError::Refused(
                "administrator access was refused".into(),
            ));
        }
        if !s
            .users
            .get(&new.user_id)
            .is_some_and(|u| !u.deactivated && u.credential_version == new.credential_version)
        {
            return Err(HostError::Refused(
                "the account or its credentials have changed".into(),
            ));
        }
        s.drop_tokens(&new.user_id, &new.device_id);
        let key = (new.user_id.clone(), new.device_id.clone());
        let display_name = s
            .devices
            .get(&key)
            .and_then(|d| d.display_name.clone())
            .or(new.client_name.clone());
        s.devices.insert(
            key,
            DeviceRec {
                display_name,
                client_id: Some(new.client_id),
                scope: Some(new.scope),
                dehydrated: false,
            },
        );
        Ok(self.issue(&mut s, &new.user_id, &new.device_id, None))
    }

    fn issue(
        &self,
        s: &mut HostState,
        user_id: &str,
        device_id: &str,
        prev: Option<String>,
    ) -> Tokens {
        let access = format!("lta_{}", crypto::random_secret());
        let refresh = format!("ltr_{}", crypto::random_secret());
        s.refresh.insert(
            refresh.clone(),
            RefreshRec {
                user_id: user_id.to_owned(),
                device_id: device_id.to_owned(),
                prev,
                next: None,
                replaced: false,
            },
        );
        s.access.insert(
            access.clone(),
            AccessRec {
                user_id: user_id.to_owned(),
                device_id: device_id.to_owned(),
                expires: self.clock.now() + self.access_ttl,
                refresh: refresh.clone(),
            },
        );
        Tokens {
            access_token: access,
            refresh_token: refresh,
            expires_in: self.access_ttl,
        }
    }
}

#[async_trait]
impl AccountDeactivation for MemoryHost {
    async fn deactivate_account(&self, user_id: &str, erase: bool) -> Result<(), HostError> {
        self.deactivate_user(user_id, erase);
        Ok(())
    }
}

#[async_trait]
impl Host for MemoryHost {
    fn supports_registration_evidence(&self) -> bool {
        true
    }

    fn external_identities(&self) -> Option<&dyn crate::ExternalIdentities> {
        self.external_identities_enabled
            .load(Ordering::Relaxed)
            .then_some(self)
    }

    fn admin_authorization(&self) -> Option<&dyn crate::AdminAuthorization> {
        self.lock().admin_grants.is_some().then_some(self)
    }

    fn account_email(&self) -> Option<&dyn crate::AccountEmail> {
        self.email_enabled.load(Ordering::Relaxed).then_some(self)
    }

    fn account_deactivation(&self) -> Option<&dyn AccountDeactivation> {
        self.deactivation_enabled
            .load(Ordering::Relaxed)
            .then_some(self)
    }

    async fn check_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, HostError> {
        let id = self.user_id(username);
        let mut s = self.lock();
        let Some(u) = s.users.get_mut(&id) else {
            return Ok(None);
        };
        if u.deactivated || !crypto::ct_eq(u.password.as_bytes(), password.as_bytes()) {
            u.wrong_passwords += 1;
            return Ok(None);
        }
        Ok(u.active(&id))
    }

    async fn user(&self, user_id: &str) -> Result<Option<User>, HostError> {
        Ok(self
            .lock()
            .users
            .get(user_id)
            .and_then(|u| u.active(user_id)))
    }

    async fn create_session(&self, new: NewSession) -> Result<Tokens, HostError> {
        self.open_session(new)
    }

    async fn token_status(&self, token: &str) -> Result<TokenStatus, HostError> {
        let now = self.clock.now();
        let s = self.lock();
        if let Some(a) = s.access.get(token).filter(|a| a.expires > now) {
            return Ok(TokenStatus::Active {
                kind: TokenKind::Access,
                session: s.session(&a.user_id, &a.device_id),
            });
        }
        if let Some(r) = s.refresh.get(token) {
            let session = s.session(&r.user_id, &r.device_id);
            return Ok(if r.replaced {
                TokenStatus::Replaced { session }
            } else {
                TokenStatus::Active {
                    kind: TokenKind::Refresh,
                    session,
                }
            });
        }
        Ok(TokenStatus::Unknown)
    }

    async fn refresh_session(&self, refresh_token: &str) -> Result<Option<Tokens>, HostError> {
        Ok(self.rotate(refresh_token, None))
    }

    async fn end_session(&self, user_id: &str, device_id: &str) -> Result<(), HostError> {
        let mut s = self.lock();
        s.devices
            .remove(&(user_id.to_owned(), device_id.to_owned()));
        s.drop_tokens(user_id, device_id);
        Ok(())
    }

    async fn devices(&self, user_id: &str) -> Result<Vec<Device>, HostError> {
        let mut devices: Vec<Device> = self
            .lock()
            .devices
            .iter()
            .filter(|((u, _), _)| u == user_id)
            .map(|((_, d), rec)| Device {
                device_id: d.clone(),
                display_name: rec.display_name.clone(),
                last_seen: None,
                last_seen_ip: None,
                client_id: rec.client_id.clone(),
                dehydrated: rec.dehydrated,
            })
            .collect();
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        Ok(devices)
    }

    async fn set_display_name(
        &self,
        user_id: &str,
        display_name: Option<&str>,
    ) -> Result<(), HostError> {
        match self
            .lock()
            .users
            .get_mut(user_id)
            .filter(|u| !u.deactivated)
        {
            Some(u) => {
                u.display_name = display_name.map(str::to_owned);
                Ok(())
            }
            None => Err(HostError::Refused("no such user".into())),
        }
    }

    async fn allow_cross_signing_reset(&self, user_id: &str) -> Result<(), HostError> {
        let mut s = self.lock();
        if !s.users.get(user_id).is_some_and(|u| !u.deactivated) {
            return Err(HostError::Refused("no such user".into()));
        }
        s.cross_signing_resets.insert(user_id.to_owned());
        Ok(())
    }

    async fn localpart_available(&self, localpart: &str) -> Result<Availability, HostError> {
        if localpart.is_empty()
            || !localpart
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._=-/".contains(&b))
        {
            return Ok(Availability::Invalid(
                "Use only a-z, 0-9 and . _ = - / in a username.".into(),
            ));
        }
        Ok(
            if self.lock().users.contains_key(&self.user_id(localpart)) {
                Availability::Taken
            } else {
                Availability::Available
            },
        )
    }

    async fn create_user(&self, new: NewUser) -> Result<User, HostError> {
        self.register(new, crate::RegistrationEvidence::default())
    }

    async fn register_user(
        &self,
        new: NewUser,
        evidence: crate::RegistrationEvidence<'_>,
    ) -> Result<User, HostError> {
        self.register(new, evidence)
    }

    async fn set_password(&self, user_id: &str, new_password: &str) -> Result<(), HostError> {
        if new_password.len() < 8 {
            return Err(HostError::Refused(
                "Use a password of at least 8 characters.".into(),
            ));
        }
        let mut s = self.lock();
        match s.users.get_mut(user_id).filter(|u| !u.deactivated) {
            Some(u) => {
                u.password = new_password.to_owned();
                u.credential_version = crypto::random_id();
                s.email.invalidate_codes(user_id);
                Ok(())
            }
            None => Err(HostError::Refused("no such user".into())),
        }
    }

    async fn authenticate(&self, access_token: &str) -> Result<Option<String>, HostError> {
        match self.whoami(access_token) {
            Some((user, _)) => Ok(Some(user)),
            None => Err(HostError::Refused("unknown or expired access token".into())),
        }
    }

    fn client_ip(&self, request: &http::request::Parts) -> Option<IpAddr> {
        // tests name the address in a header; otherwise the connection's
        request
            .headers
            .get("x-test-client-ip")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .or_else(|| {
                request
                    .extensions
                    .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                    .map(|c| c.0.ip())
            })
    }
}

/// What [`check_host`] found wrong.
#[derive(Debug, thiserror::Error)]
#[error("host contract: {0}")]
pub struct ContractViolation(pub String);

fn expect(cond: bool, what: &str) -> Result<(), ContractViolation> {
    if cond {
        Ok(())
    } else {
        Err(ContractViolation(what.to_owned()))
    }
}

fn call<T>(r: Result<T, HostError>, what: &str) -> Result<T, ContractViolation> {
    r.map_err(|e| ContractViolation(format!("{what} failed: {e}")))
}

/// Checks a [`Host`] against the contract Lithostroton relies on: password checks, session
/// creation, token status, refresh rotation with the retry window and replay detection, and
/// ending sessions, and a credential version that changes with the password. It needs an
/// existing user who may sign in, with their password, and [`Host::authenticate`] to stand for a
/// request made with an access token. It creates and ends sessions with device IDs starting
/// `LITHOCHECK`, which hold `+` and `/` as the device IDs of sign-in with a QR code do. If the
/// host has [`Host::set_password`], it changes the user's password and changes it back. If the host offers [`crate::ExternalIdentities`], it also
/// checks that capability with this user; [`check_external_identities`] checks it with two.
pub async fn check_host(
    host: &dyn Host,
    username: &str,
    password: &str,
) -> Result<(), ContractViolation> {
    let user = call(
        host.check_password(username, password).await,
        "check_password",
    )?
    .ok_or_else(|| ContractViolation("check_password refused the right password".into()))?;
    expect(
        call(
            host.check_password(username, &format!("{password}x")).await,
            "check_password",
        )?
        .is_none(),
        "check_password accepted a wrong password",
    )?;
    expect(
        call(
            host.check_password("lithocheck-no-such-user", password)
                .await,
            "check_password",
        )?
        .is_none(),
        "check_password accepted an unknown user",
    )?;
    let found = call(host.user(&user.user_id).await, "user")?
        .ok_or_else(|| ContractViolation("user() does not find a user who signed in".into()))?;
    expect(
        found.credential_version == user.credential_version,
        "user() and check_password give different credential versions",
    )?;

    // matrix-rust-sdk's QR-code sign-in uses a key in standard base64 as the device ID
    let device = format!(
        "LITHOCHECK+{}/Q",
        crypto::random_id()[..8]
            .to_ascii_uppercase()
            .replace(['-', '_'], "X")
    );
    let new = NewSession {
        user_id: user.user_id.clone(),
        device_id: device.clone(),
        client_id: "lithocheck-client".into(),
        client_name: Some("Lithostroton host check".into()),
        scope: format!("urn:matrix:client:api:* urn:matrix:client:device:{device}"),
        credential_version: user.credential_version.clone(),
    };
    expect_refused(
        host,
        &new,
        NOT_A_VERSION,
        "create_session accepted a wrong credential version",
    )
    .await?;
    let t1 = call(host.create_session(new.clone()).await, "create_session")?;
    expect(
        t1.access_token != t1.refresh_token,
        "access and refresh tokens are the same",
    )?;
    let devices = call(host.devices(&user.user_id).await, "devices")?;
    expect(
        devices.iter().any(|d| d.device_id == device),
        "devices() does not list a created device",
    )?;

    let want = Session {
        user_id: user.user_id.clone(),
        device_id: device.clone(),
        client_id: Some(new.client_id.clone()),
        scope: Some(new.scope.clone()),
    };
    expect(
        call(host.token_status(&t1.access_token).await, "token_status")?
            == TokenStatus::Active {
                kind: TokenKind::Access,
                session: want.clone(),
            },
        "token_status of a new access token is not Active(Access) with the session's client and scope",
    )?;
    expect(
        call(host.token_status(&t1.refresh_token).await, "token_status")?
            == TokenStatus::Active {
                kind: TokenKind::Refresh,
                session: want.clone(),
            },
        "token_status of a new refresh token is not Active(Refresh) with the session's client and scope",
    )?;
    expect(
        call(
            host.token_status("lithocheck-not-a-token").await,
            "token_status",
        )? == TokenStatus::Unknown,
        "token_status of a made-up token is not Unknown",
    )?;
    expect(
        call(host.authenticate(&t1.access_token).await, "authenticate")?.as_deref()
            == Some(user.user_id.as_str()),
        "authenticate() does not accept a new access token",
    )?;

    // rotation, and a retry after a lost answer
    let t2 = call(
        host.refresh_session(&t1.refresh_token).await,
        "refresh_session",
    )?
    .ok_or_else(|| ContractViolation("refresh_session refused a fresh refresh token".into()))?;
    expect(
        t2.refresh_token != t1.refresh_token,
        "refresh_session did not rotate the refresh token",
    )?;
    let t3 = call(
        host.refresh_session(&t1.refresh_token).await,
        "refresh_session",
    )?
    .ok_or_else(|| {
        ContractViolation("refresh_session refused a retry before the new tokens were used".into())
    })?;
    if t3.refresh_token != t2.refresh_token {
        expect(
            call(
                host.refresh_session(&t2.refresh_token).await,
                "refresh_session",
            )?
            .is_none(),
            "after a retry, the refresh token of the lost answer still works",
        )?;
    }
    // the new tokens are used: the old refresh token is done
    expect(
        call(host.authenticate(&t3.access_token).await, "authenticate")?.is_some(),
        "authenticate() does not accept a refreshed access token",
    )?;
    expect(
        call(
            host.refresh_session(&t1.refresh_token).await,
            "refresh_session",
        )?
        .is_none(),
        "the old refresh token still works after the new access token was used",
    )?;
    expect(
        !matches!(
            call(host.token_status(&t1.refresh_token).await, "token_status")?,
            TokenStatus::Active { .. }
        ),
        "token_status of a replaced refresh token is Active",
    )?;
    expect(
        !matches!(
            call(host.token_status(&t1.access_token).await, "token_status")?,
            TokenStatus::Active { .. }
        ),
        "the access token of a replaced refresh token still works",
    )?;

    // a session made again for the same device replaces the old tokens
    let t4 = call(host.create_session(new.clone()).await, "create_session")?;
    expect(
        !matches!(
            call(host.token_status(&t3.access_token).await, "token_status")?,
            TokenStatus::Active { .. }
        ),
        "creating a session for an existing device did not end its old tokens",
    )?;

    // ending
    call(
        host.end_session(&user.user_id, &device).await,
        "end_session",
    )?;
    for t in [&t4.access_token, &t4.refresh_token] {
        expect(
            !matches!(
                call(host.token_status(t).await, "token_status")?,
                TokenStatus::Active { .. }
            ),
            "a token of an ended session is still Active",
        )?;
    }
    expect(
        call(
            host.refresh_session(&t4.refresh_token).await,
            "refresh_session",
        )?
        .is_none(),
        "the refresh token of an ended session still works",
    )?;
    let devices = call(host.devices(&user.user_id).await, "devices")?;
    expect(
        !devices.iter().any(|d| d.device_id == device),
        "end_session left the device",
    )?;
    call(
        host.end_session(&user.user_id, &device).await,
        "end_session of an ended session",
    )?;

    // a password change ends what was approved with the password before it
    match host
        .set_password(&user.user_id, &format!("{password}-lithocheck"))
        .await
    {
        Ok(()) => {
            let changed = call(host.user(&user.user_id).await, "user");
            call(
                host.set_password(&user.user_id, password).await,
                "set_password back to the original password",
            )?;
            let back = call(host.user(&user.user_id).await, "user")?;
            let versions: Vec<_> = [changed?, back]
                .into_iter()
                .flatten()
                .map(|u| u.credential_version)
                .collect();
            expect(
                versions.len() == 2
                    && !versions.contains(&user.credential_version)
                    && versions[0] != versions[1],
                "the credential version does not become a new one with every password change",
            )?;
            expect_refused(
                host,
                &new,
                &user.credential_version,
                "create_session accepted the credential version from before a password change",
            )
            .await?;
        }
        Err(HostError::Unsupported) => {}
        Err(e) => return Err(ContractViolation(format!("set_password failed: {e}"))),
    }
    if let Some(ids) = host.external_identities() {
        identities::check_alone(host, ids, &user.user_id).await?;
    }
    Ok(())
}

/// Checks that the host creates no session for this credential version.
async fn expect_refused(
    host: &dyn Host,
    new: &NewSession,
    version: &str,
    what: &str,
) -> Result<(), ContractViolation> {
    let new = NewSession {
        credential_version: version.to_owned(),
        ..new.clone()
    };
    let (user, device) = (new.user_id.clone(), new.device_id.clone());
    match host.create_session(new).await {
        Err(HostError::Refused(_)) => {}
        Err(e) => {
            return Err(ContractViolation(format!(
                "create_session with an old credential version failed, instead of refusing: {e}"
            )));
        }
        Ok(_) => {
            call(host.end_session(&user, &device).await, "end_session")?;
            return Err(ContractViolation(what.to_owned()));
        }
    }
    let devices = call(host.devices(&user).await, "devices")?;
    expect(
        !devices.iter().any(|d| d.device_id == device),
        "a refused create_session left a device",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn memory_host_keeps_the_contract() {
        let host = MemoryHost::new("example.org", Clock::system());
        host.add_user("alice", "correct horse");
        check_host(&host, "alice", "correct horse").await.unwrap();
    }

    #[tokio::test]
    async fn replay_after_use_is_reported() {
        let host = MemoryHost::new("example.org", Clock::system());
        let alice = host.add_user("alice", "pw");
        let version = host.user(&alice).await.unwrap().unwrap().credential_version;
        let t1 = host
            .create_session(NewSession {
                user_id: alice.clone(),
                credential_version: version,
                device_id: "D".into(),
                client_id: "c".into(),
                client_name: None,
                scope: "s".into(),
            })
            .await
            .unwrap();
        let t2 = host
            .refresh_session(&t1.refresh_token)
            .await
            .unwrap()
            .unwrap();
        host.refresh_session(&t2.refresh_token)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            host.token_status(&t1.refresh_token).await.unwrap(),
            TokenStatus::Replaced { .. }
        ));
    }
}
