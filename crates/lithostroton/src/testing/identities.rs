//! An in-memory implementation of the upstream identity map for the lab.

use super::{HostError, MemoryHost, Ordering, User};
use crate::{ExternalIdentities, VerifiedIdentity};
use async_trait::async_trait;
use std::collections::hash_map::Entry;

impl MemoryHost {
    /// Enable linking and signing in through preconfigured providers in this lab.
    pub fn enable_external_identities(&self) {
        self.external_identities_enabled
            .store(true, Ordering::Relaxed);
    }
}

#[async_trait]
impl ExternalIdentities for MemoryHost {
    async fn lookup(&self, issuer: &str, subject: &str) -> Result<Option<User>, HostError> {
        let s = self.lock();
        let Some(id) = s
            .external_identities
            .get(&(issuer.to_owned(), subject.to_owned()))
        else {
            return Ok(None);
        };
        Ok(s.users.get(id).filter(|u| !u.deactivated).map(|u| User {
            user_id: id.clone(),
            display_name: u.display_name.clone(),
        }))
    }

    async fn linked(&self, user_id: &str) -> Result<Vec<(String, String)>, HostError> {
        let mut links: Vec<_> = self
            .lock()
            .external_identities
            .iter()
            .filter(|(_, u)| u.as_str() == user_id)
            .map(|(key, _)| key.clone())
            .collect();
        links.sort();
        Ok(links)
    }

    async fn account_revision(&self, user_id: &str) -> Result<Option<String>, HostError> {
        Ok(self
            .lock()
            .users
            .get(user_id)
            .filter(|u| !u.deactivated)
            .map(|u| u.credential_version.clone()))
    }

    async fn link(
        &self,
        user_id: &str,
        identity: &VerifiedIdentity,
        expected_revision: &str,
    ) -> Result<bool, HostError> {
        let mut s = self.lock();
        if !s
            .users
            .get(user_id)
            .is_some_and(|u| !u.deactivated && u.credential_version == expected_revision)
        {
            return Ok(false);
        }
        let key = (identity.issuer.clone(), identity.subject.clone());
        Ok(match s.external_identities.entry(key) {
            Entry::Occupied(o) => o.get() == user_id,
            Entry::Vacant(v) => {
                v.insert(user_id.to_owned());
                true
            }
        })
    }

    async fn unlink(
        &self,
        user_id: &str,
        issuer: &str,
        subject: &str,
        expected_revision: &str,
    ) -> Result<bool, HostError> {
        let mut s = self.lock();
        if !s
            .users
            .get(user_id)
            .is_some_and(|u| !u.deactivated && u.credential_version == expected_revision)
        {
            return Ok(false);
        }
        let key = (issuer.to_owned(), subject.to_owned());
        if s.external_identities
            .get(&key)
            .is_some_and(|id| id == user_id)
        {
            s.external_identities.remove(&key);
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Host, testing::ManualClock};

    #[tokio::test]
    async fn identity_ownership_and_local_revision_are_checked_together() {
        let host = MemoryHost::new("example.org", ManualClock::new().clock());
        let alice = host.add_user("alice", "initial password");
        let bob = host.add_user("bob", "another password");
        let revision = host.account_revision(&alice).await.unwrap().unwrap();
        let other_revision = host.account_revision(&bob).await.unwrap().unwrap();
        let identity = VerifiedIdentity {
            issuer: "https://id.example.org".into(),
            subject: "subject".into(),
            preferred_username: Some("bob".into()),
            name: None,
            verified_email: None,
        };
        assert!(
            host.lookup(&identity.issuer, &identity.subject)
                .await
                .unwrap()
                .is_none()
        );
        assert!(host.link(&alice, &identity, &revision).await.unwrap());
        assert!(!host.link(&bob, &identity, &other_revision).await.unwrap());
        assert!(
            !host
                .unlink(&bob, &identity.issuer, &identity.subject, &other_revision)
                .await
                .unwrap()
        );
        assert_eq!(
            host.lookup(&identity.issuer, &identity.subject)
                .await
                .unwrap()
                .unwrap()
                .user_id,
            alice
        );
        host.set_password(&alice, "changed password").await.unwrap();
        assert!(!host.link(&alice, &identity, &revision).await.unwrap());
        let revision = host.account_revision(&alice).await.unwrap().unwrap();
        assert!(
            host.unlink(&alice, &identity.issuer, &identity.subject, &revision)
                .await
                .unwrap()
        );
        assert!(host.link(&bob, &identity, &other_revision).await.unwrap());
        host.deactivate(&bob);
        assert!(
            host.lookup(&identity.issuer, &identity.subject)
                .await
                .unwrap()
                .is_none()
        );
    }
}
