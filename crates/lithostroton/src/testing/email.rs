//! The lab host's verified addresses and in-memory mailbox.

use std::collections::{HashMap, VecDeque};

use super::{HostError, MemoryHost, Ordering, SystemTime};
use crate::{AccountEmail, EmailCode, EmailVerification, NewSession, Tokens, User, crypto};
use async_trait::async_trait;

#[derive(PartialEq, Eq)]
enum Purpose {
    Account(String),
    Reset(String),
}

struct Pending {
    address: String,
    purpose: Purpose,
    expires_at: SystemTime,
    claimed: bool,
}

#[derive(Default)]
pub(super) struct EmailState {
    /// Canonical address to Matrix ID. An address has at most one owner.
    owners: HashMap<String, String>,
    /// The digest is the only copy of a code kept in the account database.
    proofs: HashMap<String, Pending>,
    /// Mail which tests can receive as a user would.
    outbox: VecDeque<(String, EmailCode)>,
}

impl EmailState {
    fn enqueue(&mut self, address: String, purpose: Purpose, code: &EmailCode, now: SystemTime) {
        self.proofs.retain(|_, p| {
            let superseded = p.purpose == purpose
                && (p.address == address || matches!(purpose, Purpose::Reset(_)));
            p.expires_at > now && !superseded
        });
        self.proofs.insert(
            code.digest(),
            Pending {
                address: address.clone(),
                purpose,
                expires_at: code.expires_at,
                claimed: false,
            },
        );
        self.outbox.push_back((address, code.clone()));
    }

    pub(super) fn invalidate_codes(&mut self, user_id: &str) {
        self.proofs.retain(|_, p| {
            !matches!(&p.purpose,
            Purpose::Account(id) | Purpose::Reset(id) if id == user_id)
        });
    }

    pub(super) fn deactivate(&mut self, user_id: &str) {
        self.invalidate_codes(user_id);
        self.owners.retain(|_, owner| owner != user_id);
    }

    pub(super) fn bind_address(&mut self, user_id: &str, address: &str) -> bool {
        if self.owners.contains_key(address) {
            return false;
        }
        self.proofs.retain(|_, p| p.address != address);
        self.owners.insert(address.to_owned(), user_id.to_owned());
        true
    }
}

impl MemoryHost {
    /// Enables verified addresses and the in-memory mail outbox for this lab.
    pub fn enable_account_email(&self) {
        self.email_enabled.store(true, Ordering::Relaxed);
    }

    /// Simulate a host withdrawing its email and credential-version support.
    pub fn disable_account_email(&self) {
        self.email_enabled.store(false, Ordering::Relaxed);
    }

    /// Receives the oldest undelivered verification or recovery message for this address.
    pub fn take_email_code(&self, address: &str) -> Option<EmailCode> {
        let address = crate::email::normalize_address(address)?;
        let mut s = self.lock();
        let i = s.email.outbox.iter().position(|(to, _)| to == &address)?;
        s.email.outbox.remove(i).map(|(_, code)| code)
    }
}

#[async_trait]
impl AccountEmail for MemoryHost {
    async fn check_password_versioned(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<(User, String)>, HostError> {
        Ok(self.password_and_version(username, password))
    }

    async fn credential_version(&self, user_id: &str) -> Result<Option<String>, HostError> {
        Ok(self
            .lock()
            .users
            .get(user_id)
            .filter(|u| !u.deactivated)
            .map(|u| u.credential_version.clone()))
    }

    async fn create_session_versioned(
        &self,
        new: NewSession,
        version: &str,
    ) -> Result<Tokens, HostError> {
        self.open_session(new, Some(version))
    }

    async fn addresses(&self, user_id: &str) -> Result<Vec<String>, HostError> {
        let s = self.lock();
        let mut addresses: Vec<_> = s
            .email
            .owners
            .iter()
            .filter(|(_, owner)| *owner == user_id)
            .map(|(address, _)| address.clone())
            .collect();
        addresses.sort();
        Ok(addresses)
    }

    async fn verified_user(&self, address: &str) -> Result<Option<String>, HostError> {
        let s = self.lock();
        Ok(s.email
            .owners
            .get(address)
            .filter(|id| s.users.get(*id).is_some_and(|u| !u.deactivated))
            .cloned())
    }

    async fn enqueue_verification(
        &self,
        address: &str,
        purpose: EmailVerification<'_>,
        code: &EmailCode,
    ) -> Result<(), HostError> {
        let address = address.to_owned();
        let mut s = self.lock();
        if s.email.owners.contains_key(&address) {
            return Ok(());
        }
        let purpose = match purpose {
            EmailVerification::Account(id) => {
                if !s.users.get(id).is_some_and(|u| !u.deactivated) {
                    return Err(HostError::Refused("no such user".into()));
                }
                Purpose::Account(id.to_owned())
            }
            EmailVerification::Registration => {
                s.email.outbox.push_back((address, code.clone()));
                return Ok(());
            }
        };
        s.email.enqueue(address, purpose, code, self.clock.now());
        Ok(())
    }

    async fn confirm_address(
        &self,
        user_id: &str,
        address: &str,
        digest: &str,
        now: SystemTime,
    ) -> Result<bool, HostError> {
        let address = address.to_owned();
        let mut s = self.lock();
        if s.email.owners.contains_key(&address)
            || !s.users.get(user_id).is_some_and(|u| !u.deactivated)
        {
            return Ok(false);
        }
        if !s.email.proofs.get(digest).is_some_and(|p| {
            p.address == address
                && p.expires_at > now
                && matches!(&p.purpose, Purpose::Account(id) if id == user_id)
        }) {
            return Ok(false);
        }
        Ok(s.email.bind_address(user_id, &address))
    }

    async fn remove_address(&self, user_id: &str, address: &str) -> Result<(), HostError> {
        let address = address.to_owned();
        let mut s = self.lock();
        if s.email.owners.get(&address).is_some_and(|id| id == user_id) {
            s.email.owners.remove(&address);
            s.email.proofs.retain(|_, p| p.address != address);
        }
        Ok(())
    }

    async fn enqueue_reset(&self, address: &str, code: &EmailCode) -> Result<(), HostError> {
        let address = address.to_owned();
        let mut s = self.lock();
        if let Some(id) = s.email.owners.get(&address).cloned()
            && s.users.get(&id).is_some_and(|u| !u.deactivated)
        {
            s.email
                .enqueue(address, Purpose::Reset(id), code, self.clock.now());
        }
        Ok(())
    }

    async fn claim_reset(
        &self,
        digest: &str,
        now: SystemTime,
    ) -> Result<Option<String>, HostError> {
        let mut s = self.lock();
        let super::HostState { users, email, .. } = &mut *s;
        let Some(p) = email.proofs.get_mut(digest) else {
            return Ok(None);
        };
        let Purpose::Reset(id) = &p.purpose else {
            return Ok(None);
        };
        if p.expires_at <= now
            || p.claimed
            || email.owners.get(&p.address) != Some(id)
            || !users.get(id).is_some_and(|u| !u.deactivated)
        {
            return Ok(None);
        }
        p.claimed = true;
        Ok(Some(id.clone()))
    }

    async fn reset_password(
        &self,
        user_id: &str,
        digest: &str,
        new_password: &str,
        now: SystemTime,
    ) -> Result<bool, HostError> {
        let mut s = self.lock();
        let Some(p) = s.email.proofs.get(digest) else {
            return Ok(false);
        };
        if !p.claimed
            || p.expires_at <= now
            || !matches!(&p.purpose, Purpose::Reset(id) if id == user_id)
            || !s
                .email
                .owners
                .get(&p.address)
                .is_some_and(|id| id == user_id)
        {
            return Ok(false);
        }
        let Some(user) = s.users.get_mut(user_id).filter(|u| !u.deactivated) else {
            return Ok(false);
        };
        if new_password.len() < 8 {
            return Err(HostError::Refused(
                "Use a password of at least 8 characters.".into(),
            ));
        }
        user.password = new_password.to_owned();
        user.credential_version = crypto::random_id();
        s.email.invalidate_codes(user_id);
        s.revoke_devices(user_id);
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Host, testing::ManualClock};
    use std::time::Duration;

    fn code(now: SystemTime) -> EmailCode {
        EmailCode {
            code: crypto::random_secret(),
            page: "https://example.org/recover".into(),
            expires_at: now + Duration::from_secs(60),
        }
    }

    #[tokio::test]
    async fn reset_claim_is_single_use_across_mailboxes_and_credential_changes() {
        let clock = ManualClock::new();
        let now = clock.clock().now();
        let host = MemoryHost::new("example.org", clock.clock());
        let alice = host.add_user("alice", "old password");
        let addresses = ["Alice@example.org", "alice@example.org"];
        for address in addresses {
            let v = code(now);
            host.enqueue_verification(address, EmailVerification::Account(&alice), &v)
                .await
                .unwrap();
            assert!(
                host.confirm_address(&alice, address, &v.digest(), now)
                    .await
                    .unwrap()
            );
        }
        let (first, second) = (code(now), code(now));
        host.enqueue_reset(addresses[0], &first).await.unwrap();
        host.enqueue_reset(addresses[1], &second).await.unwrap();
        assert_eq!(host.claim_reset(&first.digest(), now).await.unwrap(), None);
        assert_eq!(
            host.claim_reset(&second.digest(), now)
                .await
                .unwrap()
                .as_ref(),
            Some(&alice)
        );
        assert_eq!(host.claim_reset(&second.digest(), now).await.unwrap(), None);
        host.set_password(&alice, "changed concurrently")
            .await
            .unwrap();
        assert!(
            !host
                .reset_password(&alice, &second.digest(), "obsolete reset", now)
                .await
                .unwrap()
        );
        host.enqueue_reset(addresses[1], &first).await.unwrap();
        assert_eq!(
            host.claim_reset(&first.digest(), first.expires_at)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn credential_checked_before_a_reset_cannot_issue_a_device_after_it() {
        let clock = ManualClock::new();
        let now = clock.clock().now();
        let host = MemoryHost::new("example.org", clock.clock());
        let alice = host.add_user("alice", "previous password");
        let (_, version) = host
            .check_password_versioned(&alice, "previous password")
            .await
            .unwrap()
            .unwrap();
        let v = code(now);
        host.enqueue_verification("a@example.org", EmailVerification::Account(&alice), &v)
            .await
            .unwrap();
        assert!(
            host.confirm_address(&alice, "a@example.org", &v.digest(), now)
                .await
                .unwrap()
        );
        let reset = code(now);
        host.enqueue_reset("a@example.org", &reset).await.unwrap();
        host.claim_reset(&reset.digest(), now)
            .await
            .unwrap()
            .unwrap();
        assert!(
            host.reset_password(&alice, &reset.digest(), "new password", now)
                .await
                .unwrap()
        );
        let device = NewSession {
            user_id: alice.clone(),
            device_id: "D".into(),
            client_id: "c".into(),
            client_name: None,
            scope: "s".into(),
        };
        assert!(
            host.create_session_versioned(device.clone(), &version)
                .await
                .is_err()
        );
        let new_version = host.credential_version(&alice).await.unwrap().unwrap();
        assert_ne!(version, new_version);
        assert!(
            host.create_session_versioned(device, &new_version)
                .await
                .is_ok()
        );
    }
}
