use std::time::SystemTime;

use super::{HostState, MemoryHost, UserRec};
use crate::{HostError, NewUser, RegistrationEvidence, User, crypto};

pub(super) struct Invitation {
    uses: u32,
    expires_at: SystemTime,
}

impl MemoryHost {
    /// Mint a lab registration token. Only its digest is held in the invitation table.
    pub fn issue_registration_token(&self, uses: u32, expires_at: SystemTime) -> String {
        let token = crypto::random_secret();
        let now = self.clock.now();
        let mut s = self.lock();
        s.invitations
            .retain(|_, i| i.expires_at > now && i.uses > 0);
        s.invitations
            .insert(crypto::secret_key(&token), Invitation { uses, expires_at });
        token
    }

    /// The version and time of the terms accepted during registration.
    pub fn accepted_terms(&self, user_id: &str) -> Option<(String, SystemTime)> {
        self.lock().accepted_terms.get(user_id).cloned()
    }

    pub(super) fn register(
        &self,
        new: NewUser,
        evidence: RegistrationEvidence<'_>,
    ) -> Result<User, HostError> {
        if new.password.len() < 8 {
            return Err(HostError::Refused(
                "Use a password of at least 8 characters.".into(),
            ));
        }
        let id = self.user_id(&new.localpart);
        let mut s = self.lock();
        let now = self.clock.now();
        let HostState {
            users,
            email,
            invitations,
            accepted_terms,
            ..
        } = &mut *s;
        if users.contains_key(&id) {
            return Err(HostError::Taken);
        }
        let invite = match evidence.token {
            Some(token) => Some(
                invitations
                    .get_mut(&crypto::secret_key(token))
                    .filter(|i| i.uses > 0 && i.expires_at > now)
                    .ok_or_else(|| HostError::Refused("That invitation cannot be used.".into()))?,
            ),
            None => None,
        };
        if let Some(address) = evidence.verified_email {
            if !self.email_enabled.load(super::Ordering::Relaxed) {
                return Err(HostError::Unsupported);
            }
            if !email.bind_address(&id, address) {
                return Err(HostError::Refused(
                    "That email address cannot be used.".into(),
                ));
            }
        }
        if let Some(invite) = invite {
            invite.uses -= 1;
        }
        if let Some(terms) = evidence.terms {
            accepted_terms.insert(id.clone(), (terms.version.clone(), now));
        }
        let credential_version = crypto::random_id();
        users.insert(
            id.clone(),
            UserRec {
                credential_version: credential_version.clone(),
                password: new.password,
                display_name: None,
                deactivated: false,
                wrong_passwords: 0,
            },
        );
        Ok(User {
            user_id: id,
            display_name: None,
            credential_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Duration};

    use super::*;
    use crate::{Clock, Host, RegistrationTerms, testing::ManualClock};

    fn new_user(localpart: &str) -> NewUser {
        NewUser {
            localpart: localpart.into(),
            password: "example password".into(),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_registration_commits_one_user_per_invitation_use() {
        let host = Arc::new(MemoryHost::new("example.org", Clock::system()));
        let token = host.issue_registration_token(1, SystemTime::now() + Duration::from_secs(60));
        let ready = Arc::new(tokio::sync::Barrier::new(2));
        let submit = |name| {
            let (host, ready, token) = (host.clone(), ready.clone(), token.clone());
            tokio::spawn(async move {
                ready.wait().await;
                host.register_user(
                    new_user(name),
                    RegistrationEvidence {
                        token: Some(&token),
                        ..Default::default()
                    },
                )
                .await
            })
        };
        let (a, b) = tokio::join!(submit("alice"), submit("bob"));
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_ne!(a.is_ok(), b.is_ok());
        assert_eq!(host.lock().users.len(), 1);
        assert!(!host.lock().invitations.contains_key(&token));
    }

    #[tokio::test]
    async fn registration_conflicts_leave_token_and_terms_untouched() {
        let clock = ManualClock::new();
        let host = MemoryHost::new("example.org", clock.clock());
        host.enable_account_email();
        let now = clock.clock().now();
        let address = "A@example.org";
        host.register_user(
            new_user("alice"),
            RegistrationEvidence {
                verified_email: Some(address),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let token = host.issue_registration_token(1, now + Duration::from_secs(30));
        let terms = RegistrationTerms {
            url: "https://example.org/terms".parse().unwrap(),
            version: "v2".into(),
        };
        let evidence = |address| RegistrationEvidence {
            token: Some(&token),
            terms: Some(&terms),
            verified_email: Some(address),
        };
        assert!(matches!(
            host.register_user(new_user("alice"), evidence("B@example.org"))
                .await,
            Err(HostError::Taken)
        ));
        assert!(matches!(
            host.register_user(new_user("bob"), evidence(address)).await,
            Err(HostError::Refused(_))
        ));
        assert!(host.accepted_terms("@bob:example.org").is_none());
        let user = host
            .register_user(new_user("bob"), evidence("B@example.org"))
            .await
            .unwrap();
        assert_eq!(host.accepted_terms(&user.user_id), Some(("v2".into(), now)));
        let expired = host.issue_registration_token(2, now);
        assert!(matches!(
            host.register_user(
                new_user("carol"),
                RegistrationEvidence {
                    token: Some(&expired),
                    ..Default::default()
                }
            )
            .await,
            Err(HostError::Refused(_))
        ));
    }
}
