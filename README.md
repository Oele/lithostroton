# Lithostroton

An OAuth 2.0 authorization server for Matrix homeservers, in Rust, built to run inside the
homeserver's own process. It implements the
[OAuth 2.0 API](https://spec.matrix.org/latest/client-server-api/#oauth-20-api) of the Matrix
Client-Server specification (v1.15 and later): the sign-in, consent, token and device
authorization side of it.

λιθόστρωτον, "paved with stones": the Greek word for a mosaic floor.

Lithostroton is the sign-in of the [Asaroton](https://asaroton.org/) homeserver. Its page there,
[asaroton.org/sign-in](https://asaroton.org/sign-in/), shows the pages and lists the clients it
has been tested with.

## What it does

- Authorization server metadata (RFC 8414) for `GET /_matrix/client/v1/auth_metadata`.
- Dynamic client registration (RFC 7591) with the Matrix rules for client metadata and
  redirect URIs, including native apps' loopback and private-use-scheme redirects (RFC 8252).
  Registrations with the same metadata share one client ID, and one that nobody signs in with
  expires after 30 days. When the issuer itself is on a loopback host (a lab), clients on
  loopback may use http for their URIs too, as a web client's development server does.
- The authorization code grant with PKCE S256 (RFC 7636), always; exact redirect URI
  matching; single-use codes bound to client, redirect URI and challenge; `query` and
  `fragment` response modes; `iss` in the response (RFC 9207); `prompt=create`, `prompt=login`,
  `prompt=none`; `login_hint` (`mxid:`).
- Refresh tokens with rotation, a retry window for lost responses, and replay detection.
- Token revocation (RFC 7009): revoking either token ends the session.
- The device authorization grant (RFC 8628): user codes, polling interval, `slow_down`,
  expiry.
- Scopes `urn:matrix:client:api:*` and `urn:matrix:client:device:<device_id>`, and their
  unstable MSC2967 forms.
- Sign-in, registration and consent pages in plain, accessible HTML without scripts. The
  client's name and website are shown as what the client says about itself.
- Those pages and the account pages in English and Dutch, by the browser's `Accept-Language`.
  The texts are in the code in English, with a table for each translation
  (`crates/lithostroton/src/lang/`); a test finds what a table lacks. A host can give its own
  reasons and mail in the language of the page (`page_language()`).
- The rendezvous of sign-in with a QR code: MSC4388 (`/_matrix/client/v1/rendezvous` and
  `io.element.msc4388`), and the 2024 revision of MSC4108 that released matrix-rust-sdk
  versions speak (`org.matrix.msc4108`).
- Account pages at the account management URL (MSC4191): profile (display name), sessions
  with sign-out, password change, and the confirmation of a cross-signing reset that the
  `m.oauth` stage of User-Interactive Authentication sends users to. The specification's
  `action` and `device_id` parameters lead to the right page.
- Optional account deactivation (`org.matrix.account_deactivate`): return the host's
  `AccountDeactivation` implementation from `Host::account_deactivation` to advertise
  the action. The user confirms with their password and can request content erasure.
- Verified email addresses, email sign-in and password recovery when the homeserver
  provides `Host::account_email`. Users manage addresses at `account/email` and enter
  recovery codes at `recover`. The host queues delivery, owns verified addresses,
  consumes the expiring proofs and revokes devices on a successful reset.
- External OpenID Connect sign-in for existing accounts. Users manage their linked
  identities at `account/identities`.

## How it fits in a homeserver

The homeserver owns users, devices and tokens. It implements the `Host` trait: check a
password, create a device with an access token and a refresh token, report what a token is,
refresh, end a session, list devices, and a few more. Lithostroton keeps no copies, and since
the homeserver issues the tokens, its own token check accepts them. With each user the host
gives the version of their credentials, which it changes with the password: a browser stays
signed in to these pages for as long as that version stays the same. It is signed out as well
when a device of the account is: people sign out of their app, not of these pages. And it lets
another app or device in without asking for the password only while an app that it let in before
is still signed in; without such an app it is signed out after an hour.

Lithostroton's own state (registered clients, sign-ins in progress, browser sessions) goes in a
`Store`: a small key-value interface a homeserver keeps in one table of its database, or
`MemoryStore`.

To support OAuth sign-in for administrative tools, implement `AdminAuthorization` and
return it from `Host::admin_authorization`. A tool requests `urn:synapse:admin:*` together
with its normal Matrix API and device scopes. Only the authorization code grant accepts the
scope: its consent page shows a separate administrator-access warning and requires explicit
consent. The device authorization grant refuses it, since its tokens go to whoever polls and
a public client's `client_id` is no identity (identical metadata gets the same one).
Lithostroton and the host check the user and client when approving the request, issuing
tokens and rotating them. The host's admin API must check each token's granted scope, client
and current permission before performing the requested operation. A normal OAuth session
stays an ordinary session even for a server administrator. Hosts without this capability
reject the scope.

```rust
let config = lithostroton::Config::new(
    "https://matrix.example.org/_lithostroton/".parse()?,
    "example.org",
);
let oauth = lithostroton::Embedded::start(config, host, store).await?;

let app = axum::Router::new()
    .nest("/_lithostroton", oauth.router())
    // and serve oauth.metadata() at /_matrix/client/v1/auth_metadata
    ;
```

`Embedded::client_router()` has the rendezvous endpoints at their `/_matrix/client/...` paths,
for the homeserver to merge into its own routes.

Self-registration is off by default. When enabled with `Config::registration`,
`Config::registration_policy` can require an invitation, a verified mailbox, a CAPTCHA,
a minimum password length and agreement to a particular version of the server's terms.
The username lists match exact localparts. The email lists match exact addresses or
`@domain` (all addresses at that domain) and require mailbox verification at registration.
Usernames, domain names and bans ignore ASCII case. An exact allowed mailbox preserves
case before the `@`, and a ban overrides an allowance. All matches are exact: no
plus-addressing (`user+tag@`) or subdomain matching. Email restrictions
also apply when adding an address to an existing account. The password minimum applies to
registration, changes and recovery, alongside the host's password policy.

To enable an external OpenID Connect provider, add an `OidcProvider` to
`Config::oidc_providers` and implement `Host::external_identities`. Register the
exact callback URL `<issuer>oidc/<provider-id>/callback` with that provider.
For example, for an issuer at `https://matrix.example.org/auth/` and provider
ID `work`, the callback is `https://matrix.example.org/auth/oidc/work/callback`.
Lithostroton discovers the configured provider, uses authorization code with PKCE
and verifies the signed ID token. The host stores a unique mapping from the external
issuer and subject to an active Matrix account. Users can link or disconnect a
provider from their account page after confirming their local password. Hosts can
also provision a mapping for an existing account. The provider's discovery document and
keys are cached for ten minutes; an ID token signed with a key not in the cache fetches the
keys again, at most once a minute.

For a hosted CAPTCHA widget, set `registration_policy.captcha` to a
`CaptchaConfig::new(provider, site_key, secret)?`. Choose `CaptchaProvider::Turnstile`,
`CaptchaProvider::Hcaptcha` or `CaptchaProvider::RecaptchaV2` and register the issuer's
hostname with that provider. The challenge page loads the provider's widget and checks
its response using the provider's HTTPS verification service, including the hostname it
ran on. The password form is served on a separate page, and one solved check sends at
most three registration codes. Hosts that provide their own verification transport can use
`CaptchaConfig::with_verifier`.

Implement `Host::register_user` and return true from `Host::supports_registration_evidence`
to redeem an invitation, record the accepted terms version
and timestamp, bind the verified email address and create the user in one database
transaction. The host manages invitation issuance, use counts and expiry. The default
implementation continues to call `Host::create_user` when the request contains none of
this evidence. The `testing::MemoryHost` implementation covers these requirements for labs.
Startup checks that the configured self-registration requirements are supported by the host.

`lithostroton::testing` (feature `testing`) has an in-memory `Host` and `check_host`, a suite
of checks a homeserver can run against its own `Host` implementation, and
`check_external_identities` for the external-identity map, with two users.

## Tests

`cargo test` runs the unit and integration tests (an in-memory host, a browser with a cookie
jar, the clients' side of every flow, and the security rules below).

`cargo run -p lithostroton-sdk-check` checks Lithostroton with clients written by others:
matrix-rust-sdk's OAuth client (registration, authorization code, refresh, logout) and the
`oauth2` crate's device authorization grant, against an in-process lab served over https. With
`--homeserver URL --user NAME --password PASSWORD` it runs against a homeserver that embeds
Lithostroton.

## Security

Written to RFC 9700 (OAuth 2.0 Security Best Current Practice): no implicit grant, no open
redirects, PKCE S256 always, CSRF tokens on every form, `frame-ancestors 'none'`,
`Secure`/`HttpOnly`/`SameSite` cookies, constant-time comparisons, rate limits on password
checks and token requests, secrets stored as digests, nothing secret in logs. Each rule has a
test in `crates/lithostroton/tests/`.

To report a vulnerability, please don't open an issue: see [SECURITY.md](SECURITY.md).

## Origin

Lithostroton is written from the Matrix specification, the MSCs behind it and the IETF RFCs. It
contains no code from other implementations of this API, and uses only permissively licensed
libraries.

## Licence

Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
