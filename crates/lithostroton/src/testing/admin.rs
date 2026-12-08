use super::{HostState, MemoryHost};
use crate::{AdminAuthorization, HostError, NewSession, Tokens, admin};
use async_trait::async_trait;

impl HostState {
    pub(super) fn allows_admin(&self, user: &str, client: &str) -> bool {
        self.users.get(user).is_some_and(|u| !u.deactivated)
            && self
                .admin_grants
                .as_ref()
                .is_some_and(|grants| grants.contains(&(user.to_owned(), client.to_owned())))
    }
}

impl MemoryHost {
    /// Turn on administrative OAuth and set the permission for one specific user and client.
    pub fn set_admin_permission(&self, user: &str, client: &str, permitted: bool) {
        let mut state = self.lock();
        let grants = state.admin_grants.get_or_insert_with(Default::default);
        let pair = (user.to_owned(), client.to_owned());
        if permitted {
            grants.insert(pair);
        } else {
            grants.remove(&pair);
        }
    }

    /// Turn administrative OAuth off again, forgetting every permission.
    pub fn disable_admin_authorization(&self) {
        self.lock().admin_grants = None;
    }

    /// Check the exact token scope, client and current role as an admin API would.
    pub fn permits_admin_request(&self, access_token: &str) -> bool {
        let mut s = self.lock();
        let Some(a) = s
            .access
            .get(access_token)
            .filter(|a| a.expires > self.clock.now())
        else {
            return false;
        };
        let session = s.session(&a.user_id, &a.device_id);
        if !session.scope.as_deref().is_some_and(admin::requested)
            || !session
                .client_id
                .as_deref()
                .is_some_and(|c| s.allows_admin(&a.user_id, c))
        {
            return false;
        }
        let refresh = a.refresh.clone();
        s.used(&refresh);
        true
    }

    pub(super) fn rotate(&self, refresh_token: &str, admin_client: Option<&str>) -> Option<Tokens> {
        let mut s = self.lock();
        let r = s.refresh.get(refresh_token).filter(|r| !r.replaced)?;
        let (user, device, unused_next) = (r.user_id.clone(), r.device_id.clone(), r.next.clone());
        let session = s.session(&user, &device);
        let privileged = session.scope.as_deref().is_some_and(admin::requested);
        if let Some(client) = admin_client
            && (!privileged || session.client_id.as_deref() != Some(client))
        {
            return None;
        }
        if privileged
            && !session
                .client_id
                .as_deref()
                .is_some_and(|c| s.allows_admin(&user, c))
        {
            return None;
        }
        // A retry invalidates the tokens from the lost response.
        if let Some(next) = unused_next {
            s.drop_refresh(&next);
        }
        s.used(refresh_token);
        let tokens = self.issue(&mut s, &user, &device, Some(refresh_token.to_owned()));
        if let Some(r) = s.refresh.get_mut(refresh_token) {
            r.next = Some(tokens.refresh_token.clone());
        }
        Some(tokens)
    }
}

#[async_trait]
impl AdminAuthorization for MemoryHost {
    async fn allows(&self, user: &str, client: &str) -> Result<bool, HostError> {
        Ok(self.lock().allows_admin(user, client))
    }

    async fn create_admin_session(
        &self,
        new: NewSession,
        credential_version: Option<&str>,
    ) -> Result<Tokens, HostError> {
        if !admin::requested(&new.scope) {
            return Err(HostError::Refused("administrator scope is required".into()));
        }
        self.open_session(new, credential_version)
    }

    async fn refresh_admin_session(
        &self,
        refresh: &str,
        client: &str,
    ) -> Result<Option<Tokens>, HostError> {
        Ok(self.rotate(refresh, Some(client)))
    }
}
