//! A host that hands every call to a [`MemoryHost`], with behaviour a host may have and the
//! `MemoryHost` has not: administrator operations that trust the consent page, a password
//! change that lands while a sign-in is checked, and names the host knows as another user.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use async_trait::async_trait;
use lithostroton::{
    AccountDeactivation, AdminAuthorization, Device, Host, HostError, MemoryStore, NewSession,
    Store, TokenStatus, Tokens, User, testing::MemoryHost,
};

pub struct Wrapped {
    pub inner: Arc<MemoryHost>,
    store: Arc<MemoryStore>,
    /// Administrator access as [`AdminAuthorization::allows`] answers it. Issuing and refreshing
    /// administrator tokens do not check it again: they ask the inner host, which lets the
    /// test's pairs have it.
    pub admin_allowed: AtomicBool,
    /// After the next right password, change the password to this one and revoke the user's
    /// browser sessions, as a password change on the account pages does.
    pub change_password_after_check: Mutex<Option<String>>,
    /// The same after the next password change on the account pages.
    pub change_password_after_change: Mutex<Option<String>>,
    /// Names the host knows as another username.
    pub aliases: Mutex<HashMap<String, String>>,
    /// The language of the page ([`lithostroton::page_language`]) at each password check.
    pub languages: Mutex<Vec<&'static str>>,
}

impl Wrapped {
    pub fn new(inner: Arc<MemoryHost>, store: Arc<MemoryStore>) -> Wrapped {
        Wrapped {
            inner,
            store,
            admin_allowed: AtomicBool::new(true),
            change_password_after_check: Mutex::new(None),
            change_password_after_change: Mutex::new(None),
            aliases: Mutex::new(HashMap::new()),
            languages: Mutex::new(Vec::new()),
        }
    }

    /// Writes a new browser-session generation for the user, as Lithostroton does when the
    /// password changes.
    async fn revoke_browsers(&self, user_id: &str, new_password: &str) {
        let generation = serde_json::to_vec(&format!("changed to {new_password}")).unwrap();
        match self.store.get("browser_epoch", user_id).await.unwrap() {
            Some(old) => assert!(
                self.store
                    .replace("browser_epoch", user_id, &old, &generation, None)
                    .await
                    .unwrap()
            ),
            None => assert!(
                self.store
                    .insert("browser_epoch", user_id, &generation, None)
                    .await
                    .unwrap()
            ),
        }
    }
}

#[async_trait]
impl AdminAuthorization for Wrapped {
    async fn allows(&self, user_id: &str, client_id: &str) -> Result<bool, HostError> {
        Ok(self.admin_allowed.load(Ordering::Relaxed)
            && self.inner.allows(user_id, client_id).await?)
    }

    async fn create_admin_session(&self, new: NewSession) -> Result<Tokens, HostError> {
        self.inner.create_admin_session(new).await
    }

    async fn refresh_admin_session(
        &self,
        refresh_token: &str,
        client_id: &str,
    ) -> Result<Option<Tokens>, HostError> {
        self.inner
            .refresh_admin_session(refresh_token, client_id)
            .await
    }
}

#[async_trait]
impl Host for Wrapped {
    fn admin_authorization(&self) -> Option<&dyn AdminAuthorization> {
        self.inner.admin_authorization().map(|_| self as _)
    }

    fn account_deactivation(&self) -> Option<&dyn AccountDeactivation> {
        self.inner.account_deactivation()
    }

    async fn check_password(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<User>, HostError> {
        self.languages
            .lock()
            .unwrap()
            .push(lithostroton::page_language());
        let alias = self.aliases.lock().unwrap().get(username).cloned();
        let user = self
            .inner
            .check_password(alias.as_deref().unwrap_or(username), password)
            .await?;
        if let Some(user) = &user {
            let change = self.change_password_after_check.lock().unwrap().take();
            if let Some(new_password) = change {
                self.inner
                    .set_password(&user.user_id, &new_password)
                    .await?;
                self.revoke_browsers(&user.user_id, &new_password).await;
            }
        }
        Ok(user)
    }

    async fn user(&self, user_id: &str) -> Result<Option<User>, HostError> {
        self.inner.user(user_id).await
    }

    async fn create_session(&self, new: NewSession) -> Result<Tokens, HostError> {
        self.inner.create_session(new).await
    }

    async fn token_status(&self, token: &str) -> Result<TokenStatus, HostError> {
        self.inner.token_status(token).await
    }

    async fn refresh_session(&self, refresh_token: &str) -> Result<Option<Tokens>, HostError> {
        self.inner.refresh_session(refresh_token).await
    }

    async fn end_session(&self, user_id: &str, device_id: &str) -> Result<(), HostError> {
        self.inner.end_session(user_id, device_id).await
    }

    async fn devices(&self, user_id: &str) -> Result<Vec<Device>, HostError> {
        self.inner.devices(user_id).await
    }

    async fn set_display_name(
        &self,
        user_id: &str,
        display_name: Option<&str>,
    ) -> Result<(), HostError> {
        self.inner.set_display_name(user_id, display_name).await
    }

    async fn allow_cross_signing_reset(&self, user_id: &str) -> Result<(), HostError> {
        self.inner.allow_cross_signing_reset(user_id).await
    }

    async fn set_password(&self, user_id: &str, new_password: &str) -> Result<(), HostError> {
        self.inner.set_password(user_id, new_password).await?;
        let change = self.change_password_after_change.lock().unwrap().take();
        if let Some(other) = change {
            self.inner.set_password(user_id, &other).await?;
            self.revoke_browsers(user_id, &other).await;
        }
        Ok(())
    }

    async fn authenticate(&self, access_token: &str) -> Result<Option<String>, HostError> {
        self.inner.authenticate(access_token).await
    }

    fn client_ip(&self, request: &http::request::Parts) -> Option<IpAddr> {
        self.inner.client_ip(request)
    }
}
