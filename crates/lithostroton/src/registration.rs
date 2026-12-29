//! Requirements for creating an account through the registration page.

use std::fmt;

use url::Url;

use crate::{
    CaptchaConfig, ConfigError,
    config::is_loopback,
    email::normalize_address,
    lang::t,
    pages::{FormError, esc, field, hidden},
};

/// What [`RegistrationPolicy::check_registration`] refuses: the IDs of the fields of the
/// registration form it is about, and what to tell the user.
pub(crate) type Refusal = (&'static [&'static str], String);

/// The homeserver's terms. Assign a new version when the text changes.
#[derive(Clone, Debug)]
pub struct RegistrationTerms {
    pub url: Url,
    pub version: String,
}

/// Optional registration controls. Empty lists and a minimum length of zero defer to the host.
/// The host can always impose additional requirements.
#[derive(Clone, Debug, Default)]
pub struct RegistrationPolicy {
    /// Ask for an invitation and redeem it in the account-creation transaction.
    pub require_token: bool,
    /// Prove ownership of an email address before creating an account. Configuring
    /// either email list also requires this.
    pub require_email: bool,
    /// Exact Matrix localparts, ignoring ASCII case.
    pub allowed_usernames: Vec<String>,
    pub banned_usernames: Vec<String>,
    /// Exact addresses or `@example.org` for every address at that exact domain.
    /// A mailbox local-part on the allowlist is case-sensitive. Bans ignore ASCII case.
    pub allowed_emails: Vec<String>,
    pub banned_emails: Vec<String>,
    /// Minimum length in Unicode scalar values for a new password at registration,
    /// password change and password recovery.
    pub minimum_password_length: usize,
    /// Require express acceptance and have the host record this version on account creation.
    pub terms: Option<RegistrationTerms>,
    /// Human verification before registration.
    pub captcha: Option<CaptchaConfig>,
}

impl RegistrationPolicy {
    pub(crate) fn validate_host(
        &self,
        supports_evidence: bool,
        supports_mail: bool,
    ) -> Result<(), ConfigError> {
        if self.requires_email() && !supports_mail {
            return Err(ConfigError::RegistrationPolicy(
                "verified-email registration needs a host with AccountEmail",
            ));
        }
        if (self.require_token || self.terms.is_some() || self.requires_email())
            && !supports_evidence
        {
            return Err(ConfigError::RegistrationPolicy(
                "this policy requires a host with atomic registration evidence support",
            ));
        }
        Ok(())
    }

    pub(crate) fn requires_email(&self) -> bool {
        self.require_email || !self.allowed_emails.is_empty() || !self.banned_emails.is_empty()
    }

    fn username_allowed(&self, localpart: &str) -> bool {
        let matches = |s: &String| s.eq_ignore_ascii_case(localpart);
        !self.banned_usernames.iter().any(matches)
            && (self.allowed_usernames.is_empty() || self.allowed_usernames.iter().any(matches))
    }

    pub(crate) fn email_allowed(&self, address: &str) -> bool {
        let Some((local, domain)) = address.split_once('@') else {
            return false;
        };
        let matches = |rule: &str, ban: bool| {
            rule.split_once('@').is_some_and(|(mailbox, host)| {
                host.eq_ignore_ascii_case(domain)
                    && (mailbox.is_empty()
                        || mailbox == local
                        || ban && mailbox.eq_ignore_ascii_case(local))
            })
        };
        !self.banned_emails.iter().any(|r| matches(r, true))
            && (self.allowed_emails.is_empty()
                || self.allowed_emails.iter().any(|r| matches(r, false)))
    }

    /// The sentence below a field for a new password that says how long it has to be, with
    /// its ID `id` to describe the field by: said before the form is sent, as a refused form
    /// comes back without its passwords. Nothing if any length will do.
    pub(crate) fn password_help(&self, id: &'static str) -> (String, Option<&'static str>) {
        if self.minimum_password_length == 0 {
            return (String::new(), None);
        }
        let help = format!(
            "<p class=\"note\" id=\"{id}\">{}</p>\n",
            t!(
                "Use at least {n} characters.",
                n = self.minimum_password_length.to_string()
            )
        );
        (help, Some(id))
    }

    pub(crate) fn password_error(&self, password: &str) -> Option<String> {
        (password.chars().count() < self.minimum_password_length).then(|| {
            t!(
                "Choose a password with at least {n} characters.",
                n = self.minimum_password_length.to_string()
            )
        })
    }

    pub(crate) fn validate(&self) -> Result<(), ConfigError> {
        if let Some(captcha) = &self.captcha {
            captcha.validate()?;
        }
        if let Some(terms) = &self.terms {
            let url = &terms.url;
            if terms.version.trim().is_empty()
                || terms.version.len() > 255
                || terms.version.chars().any(char::is_control)
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || !(url.scheme() == "https" || url.scheme() == "http" && is_loopback(url))
            {
                return Err(ConfigError::RegistrationPolicy(
                    "terms need a version and an HTTPS URL (HTTP is allowed on loopback)",
                ));
            }
        }
        for rule in self.allowed_emails.iter().chain(&self.banned_emails) {
            let probe = if rule.starts_with('@') {
                format!("user{rule}")
            } else {
                rule.clone()
            };
            if rule.trim() != rule || normalize_address(&probe).is_none() {
                return Err(ConfigError::RegistrationPolicy(
                    "email rules must be addresses or @domain names",
                ));
            }
        }
        Ok(())
    }

    pub(crate) fn fields(&self, error: Option<FormError>) -> String {
        let mut html = String::new();
        if self.require_token {
            html.push_str(&format!(
                "<label for=\"registration-token\">{}</label>\n\
                <input type=\"password\" id=\"registration-token\" name=\"registration_token\" \
                autocomplete=\"off\" required{}>\n",
                t!("Invitation code"),
                field(error, "registration-token", None, false)
            ));
        }
        if let Some(terms) = &self.terms {
            html.push_str(&format!(
                "{}<p class=\"check\"><label><input type=\"checkbox\" id=\"accept-terms\" \
                 name=\"accept_terms\" value=\"yes\" required{}> \
                 {}</label></p>\n",
                hidden("terms_version", &terms.version),
                field(error, "accept-terms", None, false),
                t!(
                    "I accept the <a href=\"{url}\" target=\"_blank\" rel=\"noopener \
                     noreferrer\">server terms of service</a> (version {version}).",
                    url = esc(terms.url.as_str()),
                    version = esc(&terms.version)
                )
            ));
        }
        html
    }

    pub(crate) fn check_registration<'a>(
        &'a self,
        localpart: &str,
        password: &str,
        form: &'a crate::form::Params,
    ) -> Result<RegistrationEvidence<'a>, Refusal> {
        if !self.username_allowed(localpart) {
            return Err((
                &["username"],
                t!("This username cannot be registered here.").into(),
            ));
        }
        if let Some(message) = self.password_error(password) {
            return Err((&["password", "password2"], message));
        }
        if let Some(terms) = &self.terms
            && (form.get("accept_terms") != Some("yes")
                || form.get("terms_version") != Some(terms.version.as_str()))
        {
            return Err((
                &["accept-terms"],
                t!("Read and accept the current server terms of service.").into(),
            ));
        }
        let token = if self.require_token {
            Some(
                form.get("registration_token")
                    .filter(|s| !s.is_empty() && s.len() <= 1024)
                    .ok_or_else(|| -> Refusal {
                        (
                            &["registration-token"],
                            t!("Enter a valid invitation code.").into(),
                        )
                    })?,
            )
        } else {
            None
        };
        Ok(RegistrationEvidence {
            token,
            terms: self.terms.as_ref(),
            verified_email: None,
        })
    }
}

/// Evidence for the atomic account-creation transaction in [`crate::Host::register_user`].
#[derive(Default)]
pub struct RegistrationEvidence<'a> {
    /// The invitation as presented. Store only a digest and never log this value.
    pub token: Option<&'a str>,
    /// The server terms shown and accepted on this submission.
    pub terms: Option<&'a RegistrationTerms>,
    /// A normalized address whose user just proved control of the mailbox.
    pub verified_email: Option<&'a str>,
}

impl fmt::Debug for RegistrationEvidence<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationEvidence")
            .field("has_token", &self.token.is_some())
            .field("terms", &self.terms)
            .field("has_verified_email", &self.verified_email.is_some())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_rules_use_exact_domains_and_deny_wins() {
        let policy = RegistrationPolicy {
            allowed_emails: vec!["@Example.org".into(), "Someone@else.example".into()],
            banned_emails: vec!["reserved@example.org".into()],
            ..RegistrationPolicy::default()
        };
        assert!(policy.requires_email());
        assert!(policy.email_allowed("Alice@example.org"));
        assert!(policy.email_allowed("Someone@ELSE.example"));
        assert!(!policy.email_allowed("someone@ELSE.example"));
        assert!(!policy.email_allowed("RESERVED@example.org"));
        assert!(!policy.email_allowed("Alice@sub.example.org"));
        assert!(!policy.email_allowed("Alice@example.org.evil"));
    }

    #[test]
    fn registration_settings_are_checked_at_startup() {
        let mut policy = RegistrationPolicy {
            allowed_emails: vec!["@invalid..example".into()],
            ..RegistrationPolicy::default()
        };
        assert!(policy.validate().is_err());
        policy.allowed_emails = vec!["a@example.org".into(), "@example.org".into()];
        assert!(policy.validate().is_ok());
        policy.terms = Some(RegistrationTerms {
            url: "javascript:alert(1)".parse().unwrap(),
            version: "v1".into(),
        });
        assert!(policy.validate().is_err());
    }

    #[test]
    fn host_capabilities_match_the_policy() {
        let mut policy = RegistrationPolicy {
            minimum_password_length: 12,
            ..Default::default()
        };
        assert!(policy.validate_host(false, false).is_ok());
        policy.require_token = true;
        assert!(policy.validate_host(false, true).is_err());
        assert!(policy.validate_host(true, false).is_ok());
        policy.allowed_emails = vec!["@example.org".into()];
        assert!(policy.validate_host(true, false).is_err());
        assert!(policy.validate_host(true, true).is_ok());
    }
}
