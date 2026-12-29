//! An in-memory implementation of the upstream identity map for the lab, and the checks of
//! the [`ExternalIdentities`] contract.

use super::{
    ContractViolation, HostError, MemoryHost, NOT_A_VERSION, Ordering, User, call, expect,
};
use crate::{ExternalIdentities, Host, VerifiedIdentity, crypto};
use async_trait::async_trait;
use std::collections::hash_map::Entry;

/// Random lowercase letters and digits.
fn random() -> String {
    crypto::random_id()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// A made-up identity at a made-up issuer: lowercase letters, so that the case can change.
fn made_up_identity() -> VerifiedIdentity {
    VerifiedIdentity {
        issuer: format!("https://lithocheck.invalid/{}", random()),
        subject: format!("lithocheck-{}", random()),
        preferred_username: Some("lithocheck".into()),
        name: None,
        verified_email: None,
    }
}

async fn owner(
    ids: &dyn ExternalIdentities,
    issuer: &str,
    subject: &str,
) -> Result<Option<String>, ContractViolation> {
    Ok(call(ids.lookup(issuer, subject).await, "lookup")?.map(|u| u.user_id))
}

/// The credential version of an active user.
async fn version(host: &dyn Host, user_id: &str) -> Result<String, ContractViolation> {
    call(host.user(user_id).await, "user")?
        .map(|user| user.credential_version)
        .ok_or_else(|| ContractViolation("user() of an active user is None".into()))
}

/// The checks with one active user, which [`super::check_host`] runs when the host offers
/// [`ExternalIdentities`]. They link and unlink made-up identities at `lithocheck.invalid`.
pub(super) async fn check_alone(
    host: &dyn Host,
    ids: &dyn ExternalIdentities,
    user_id: &str,
) -> Result<(), ContractViolation> {
    let current = version(host, user_id).await?;
    expect(
        version(host, user_id).await? == current,
        "the credential version changed without a change of credentials",
    )?;
    let identity = made_up_identity();
    let (issuer, subject) = (identity.issuer.as_str(), identity.subject.as_str());
    expect(
        owner(ids, issuer, subject).await?.is_none(),
        "lookup found an identity nobody linked",
    )?;
    expect(
        !call(ids.link(user_id, &identity, NOT_A_VERSION).await, "link")?,
        "link accepted a wrong credential version",
    )?;
    expect(
        owner(ids, issuer, subject).await?.is_none(),
        "link with a wrong credential version linked the identity",
    )?;
    expect(
        call(ids.link(user_id, &identity, &current).await, "link")?,
        "link refused an unowned identity for an active user with the current credential version",
    )?;
    expect(
        owner(ids, issuer, subject).await?.as_deref() == Some(user_id),
        "lookup does not find the user an identity was linked to",
    )?;
    expect(
        call(ids.linked(user_id).await, "linked")?
            .contains(&(issuer.to_owned(), subject.to_owned())),
        "linked() does not list a linked identity",
    )?;
    expect(
        call(ids.link(user_id, &identity, &current).await, "link")?,
        "link refused an identity the user already owns",
    )?;
    for (iss, sub) in [
        (issuer.to_ascii_uppercase(), subject.to_owned()),
        (issuer.to_owned(), subject.to_ascii_uppercase()),
    ] {
        expect(
            owner(ids, &iss, &sub).await?.is_none(),
            "lookup ignores the case of the issuer or subject",
        )?;
        expect(
            !call(ids.unlink(user_id, &iss, &sub, &current).await, "unlink")?,
            "unlink ignores the case of the issuer or subject",
        )?;
    }

    let server = user_id.split_once(':').map_or("", |(_, s)| s);
    let nobody = format!("@lithocheck-nobody-{}:{server}", random());
    let other = made_up_identity();
    expect(
        call(host.user(&nobody).await, "user")?.is_none(),
        "user() of an unknown user is not None",
    )?;
    expect(
        !call(ids.link(&nobody, &other, &current).await, "link")?
            && owner(ids, &other.issuer, &other.subject).await?.is_none(),
        "link linked an identity to an unknown user",
    )?;

    expect(
        !call(
            ids.unlink(user_id, issuer, subject, NOT_A_VERSION).await,
            "unlink",
        )?,
        "unlink accepted a wrong credential version",
    )?;
    expect(
        owner(ids, issuer, subject).await?.as_deref() == Some(user_id),
        "unlink with a wrong credential version removed the identity",
    )?;
    expect(
        call(
            ids.unlink(user_id, issuer, subject, &current).await,
            "unlink",
        )?,
        "unlink refused the user's own identity with the current credential version",
    )?;
    expect(
        owner(ids, issuer, subject).await?.is_none(),
        "lookup still finds an unlinked identity",
    )?;
    expect(
        !call(ids.linked(user_id).await, "linked")?
            .contains(&(issuer.to_owned(), subject.to_owned())),
        "linked() still lists an unlinked identity",
    )
}

/// Checks [`Host::external_identities`] with two users who may sign in, with their passwords:
/// what [`super::check_host`] checks with one, and that an identity belongs to one user at a
/// time, that only its owner can unlink it, and that a link or unlink confirmed with the
/// password from before a password change fails. It changes the
/// first user's password and changes it back, if the host supports [`Host::set_password`]. It
/// links and unlinks made-up identities at `lithocheck.invalid`.
pub async fn check_external_identities(
    host: &dyn Host,
    username: &str,
    password: &str,
    other_username: &str,
    other_password: &str,
) -> Result<(), ContractViolation> {
    let ids = host
        .external_identities()
        .ok_or_else(|| ContractViolation("the host does not offer external identities".into()))?;
    let mut users = Vec::new();
    for (name, pw) in [(username, password), (other_username, other_password)] {
        let user = call(host.check_password(name, pw).await, "check_password")?
            .ok_or_else(|| ContractViolation("check_password refused the right password".into()))?;
        users.push(user.user_id);
    }
    let (a, b) = (users[0].as_str(), users[1].as_str());
    expect(a != b, "the two users are the same")?;
    check_alone(host, ids, a).await?;
    check_pair(host, ids, (a, password), b).await
}

async fn check_pair(
    host: &dyn Host,
    ids: &dyn ExternalIdentities,
    (a, password): (&str, &str),
    b: &str,
) -> Result<(), ContractViolation> {
    let mut ver_a = version(host, a).await?;
    let ver_b = version(host, b).await?;
    let identity = made_up_identity();
    let (issuer, subject) = (identity.issuer.as_str(), identity.subject.as_str());
    expect(
        call(ids.link(a, &identity, &ver_a).await, "link")?,
        "link refused an unowned identity for an active user with the current credential version",
    )?;
    expect(
        !call(ids.link(b, &identity, &ver_b).await, "link")?,
        "link linked an identity that belongs to another user",
    )?;
    expect(
        owner(ids, issuer, subject).await?.as_deref() == Some(a),
        "linking an identity to another user took it from its owner",
    )?;
    expect(
        !call(ids.linked(b).await, "linked")?.contains(&(issuer.to_owned(), subject.to_owned())),
        "linked() lists another user's identity",
    )?;
    expect(
        !call(ids.unlink(b, issuer, subject, &ver_b).await, "unlink")?,
        "unlink removed another user's identity",
    )?;
    expect(
        owner(ids, issuer, subject).await?.as_deref() == Some(a),
        "unlink by another user removed the identity",
    )?;

    match host
        .set_password(a, &format!("{password}-lithocheck"))
        .await
    {
        Ok(()) => {
            let changed = version(host, a).await;
            call(
                host.set_password(a, password).await,
                "set_password back to the original password",
            )?;
            expect(
                changed? != ver_a,
                "the credential version did not change with the password",
            )?;
            let other = made_up_identity();
            expect(
                !call(ids.link(a, &other, &ver_a).await, "link")?,
                "link accepted the credential version from before a password change",
            )?;
            expect(
                !call(ids.unlink(a, issuer, subject, &ver_a).await, "unlink")?,
                "unlink accepted the credential version from before a password change",
            )?;
            ver_a = version(host, a).await?;
        }
        Err(HostError::Unsupported) => {}
        Err(e) => return Err(ContractViolation(format!("set_password failed: {e}"))),
    }

    expect(
        call(ids.unlink(a, issuer, subject, &ver_a).await, "unlink")?,
        "unlink refused the user's own identity with the current credential version",
    )?;
    expect(
        call(ids.link(b, &identity, &ver_b).await, "link")?,
        "an unlinked identity cannot be linked to another user",
    )?;
    expect(
        owner(ids, issuer, subject).await?.as_deref() == Some(b),
        "lookup does not find the new owner of an identity",
    )?;
    expect(
        call(ids.unlink(b, issuer, subject, &ver_b).await, "unlink")?,
        "unlink refused the user's own identity with the current credential version",
    )
}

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
        Ok(s.users.get(id).and_then(|u| u.active(id)))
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

    async fn link(
        &self,
        user_id: &str,
        identity: &VerifiedIdentity,
        credential_version: &str,
    ) -> Result<bool, HostError> {
        let mut s = self.lock();
        if !s
            .users
            .get(user_id)
            .is_some_and(|u| !u.deactivated && u.credential_version == credential_version)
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
        credential_version: &str,
    ) -> Result<bool, HostError> {
        let mut s = self.lock();
        if !s
            .users
            .get(user_id)
            .is_some_and(|u| !u.deactivated && u.credential_version == credential_version)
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
    use crate::testing::{ManualClock, check_host};

    #[tokio::test]
    async fn memory_host_keeps_the_identity_contract() {
        let host = MemoryHost::new("example.org", ManualClock::new().clock());
        host.add_user("alice", "initial password");
        host.add_user("bob", "another password");
        host.enable_external_identities();
        check_host(&host, "alice", "initial password")
            .await
            .unwrap();
        check_external_identities(
            &host,
            "alice",
            "initial password",
            "bob",
            "another password",
        )
        .await
        .unwrap();
        assert!(
            check_external_identities(
                &host,
                "alice",
                "initial password",
                "alice",
                "initial password"
            )
            .await
            .is_err()
        );
    }

    /// A map that breaks one rule of the contract.
    struct Careless {
        host: MemoryHost,
        flaw: Flaw,
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Flaw {
        IgnoresVersion,
        TakesIdentities,
        UnlinksAnyone,
    }

    #[async_trait]
    impl ExternalIdentities for Careless {
        async fn lookup(&self, issuer: &str, subject: &str) -> Result<Option<User>, HostError> {
            self.host.lookup(issuer, subject).await
        }

        async fn linked(&self, user_id: &str) -> Result<Vec<(String, String)>, HostError> {
            self.host.linked(user_id).await
        }

        async fn link(
            &self,
            user_id: &str,
            identity: &VerifiedIdentity,
            credential_version: &str,
        ) -> Result<bool, HostError> {
            let key = (identity.issuer.clone(), identity.subject.clone());
            let current = self.host.user(user_id).await?.map(|u| u.credential_version);
            match self.flaw {
                Flaw::IgnoresVersion if current.is_some() => {
                    self.host
                        .lock()
                        .external_identities
                        .insert(key, user_id.to_owned());
                    Ok(true)
                }
                Flaw::TakesIdentities if current.as_deref() == Some(credential_version) => {
                    self.host
                        .lock()
                        .external_identities
                        .insert(key, user_id.to_owned());
                    Ok(true)
                }
                _ => self.host.link(user_id, identity, credential_version).await,
            }
        }

        async fn unlink(
            &self,
            user_id: &str,
            issuer: &str,
            subject: &str,
            credential_version: &str,
        ) -> Result<bool, HostError> {
            let key = (issuer.to_owned(), subject.to_owned());
            let current = self.host.user(user_id).await?.map(|u| u.credential_version);
            if self.flaw == Flaw::UnlinksAnyone && current.as_deref() == Some(credential_version) {
                return Ok(self.host.lock().external_identities.remove(&key).is_some());
            }
            self.host
                .unlink(user_id, issuer, subject, credential_version)
                .await
        }
    }

    #[tokio::test]
    async fn the_identity_checks_find_a_broken_contract() {
        for (flaw, found) in [
            (
                Flaw::IgnoresVersion,
                "link accepted a wrong credential version",
            ),
            (
                Flaw::TakesIdentities,
                "link linked an identity that belongs to another user",
            ),
            (
                Flaw::UnlinksAnyone,
                "unlink removed another user's identity",
            ),
        ] {
            let host = MemoryHost::new("example.org", ManualClock::new().clock());
            let alice = host.add_user("alice", "initial password");
            let bob = host.add_user("bob", "another password");
            let careless = Careless { host, flaw };
            let result = match check_alone(&careless.host, &careless, &alice).await {
                Ok(()) => {
                    check_pair(
                        &careless.host,
                        &careless,
                        (&alice, "initial password"),
                        &bob,
                    )
                    .await
                }
                Err(e) => Err(e),
            };
            assert_eq!(result.unwrap_err().0, found);
        }
    }

    #[tokio::test]
    async fn identity_ownership_and_credential_version_are_checked_together() {
        let host = MemoryHost::new("example.org", ManualClock::new().clock());
        let alice = host.add_user("alice", "initial password");
        let bob = host.add_user("bob", "another password");
        let current = version(&host, &alice).await.unwrap();
        let other = version(&host, &bob).await.unwrap();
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
        assert!(host.link(&alice, &identity, &current).await.unwrap());
        assert!(!host.link(&bob, &identity, &other).await.unwrap());
        assert!(
            !host
                .unlink(&bob, &identity.issuer, &identity.subject, &other)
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
        assert!(!host.link(&alice, &identity, &current).await.unwrap());
        let current = version(&host, &alice).await.unwrap();
        assert!(
            host.unlink(&alice, &identity.issuer, &identity.subject, &current)
                .await
                .unwrap()
        );
        assert!(host.link(&bob, &identity, &other).await.unwrap());
        host.deactivate(&bob);
        assert!(
            host.lookup(&identity.issuer, &identity.subject)
                .await
                .unwrap()
                .is_none()
        );
    }
}
