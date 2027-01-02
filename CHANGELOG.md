# Changelog

## [v0.10.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.9.0...v0.10.0) (2027-01-02)

### Features

- request account deletion by email after a recent sign-in ([#57](https://github.com/ostendorf-cloud/accounts-go/pull/57))
- require selected passkeys after email sign-in ([#56](https://github.com/ostendorf-cloud/accounts-go/pull/56))
- **mailrender:** render branded HTML and plain text email together ([#53](https://github.com/ostendorf-cloud/accounts-go/pull/53))

## [v0.9.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.8.0...v0.9.0) (2026-12-31)

### Breaking Changes

- require fresh mobile approval and repair session and profile cleanup ([#51](https://github.com/ostendorf-cloud/accounts-go/pull/51))

### Features

- let browsers sign out all other sessions ([#54](https://github.com/ostendorf-cloud/accounts-go/pull/54))

## [v0.8.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.7.0...v0.8.0) (2026-12-29)

### Features

- add structured profiles, provisioning, and session management ([#50](https://github.com/ostendorf-cloud/accounts-go/pull/50))
- add mobile sign-in with PKCE and rotating sessions ([#47](https://github.com/ostendorf-cloud/accounts-go/pull/47))

### Bug Fixes

- validate invitation dates before storage ([#48](https://github.com/ostendorf-cloud/accounts-go/pull/48))
- honor the email confirmation requirement shown before deletion ([#44](https://github.com/ostendorf-cloud/accounts-go/pull/44))

## [v0.7.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.6.0...v0.7.0) (2026-12-29)

### Features

- allow loopback HTTP and report rejected passkey counters ([#35](https://github.com/ostendorf-cloud/accounts-go/pull/35))

## [v0.6.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.5.0...v0.6.0) (2026-12-29)

### Breaking Changes

- **deletion:** confirm account deletion by email ([#29](https://github.com/ostendorf-cloud/accounts-go/pull/29))

### Features

- revoke stored Apple refresh tokens on account deletion ([#31](https://github.com/ostendorf-cloud/accounts-go/pull/31))
- add app-verified sign-in, idle sessions and operator deletion ([#32](https://github.com/ostendorf-cloud/accounts-go/pull/32))

## [v0.5.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.4.0...v0.5.0) (2026-12-29)

### Features

- add scoped invitations and trusted server operations ([#27](https://github.com/ostendorf-cloud/accounts-go/pull/27))
- **oidc:** name the kind of each sign-in provider ([#25](https://github.com/ostendorf-cloud/accounts-go/pull/25))

## [v0.4.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.3.0...v0.4.0) (2026-12-28)

### Features

- add invitations by link and email ([#24](https://github.com/ostendorf-cloud/accounts-go/pull/24))
- add email link sign-in ([#23](https://github.com/ostendorf-cloud/accounts-go/pull/23))
- **oidc:** support Microsoft accounts across tenants ([#22](https://github.com/ostendorf-cloud/accounts-go/pull/22))
- **postgres:** isolate account storage by schema ([#20](https://github.com/ostendorf-cloud/accounts-go/pull/20))

## [v0.3.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.2.0...v0.3.0) (2026-12-28)

### Features

- **oidc:** return browsers to a fixed application page ([#18](https://github.com/ostendorf-cloud/accounts-go/pull/18))
- let people manage their display name and profile picture ([#16](https://github.com/ostendorf-cloud/accounts-go/pull/16))

## [v0.2.0](https://github.com/ostendorf-cloud/accounts-go/compare/v0.1.1...v0.2.0) (2026-12-28)

### Features

- allow password sign-in over loopback HTTP ([#13](https://github.com/ostendorf-cloud/accounts-go/pull/13))

## [v0.1.1](https://github.com/ostendorf-cloud/accounts-go/compare/v0.1.0...v0.1.1) (2026-12-28)

### Bug Fixes

- use SameSite=Lax and Max-Age for session and CSRF cookies ([#11](https://github.com/ostendorf-cloud/accounts-go/pull/11))

## v0.1.0 (2026-12-28)

### Breaking Changes

- require fresh authentication for credentials and API keys ([#9](https://github.com/ostendorf-cloud/accounts-go/pull/9))

### Features

- report sign-in methods and linked identities ([#10](https://github.com/ostendorf-cloud/accounts-go/pull/10))
- require fresh proof for account deletion and retry app cleanup ([#8](https://github.com/ostendorf-cloud/accounts-go/pull/8))
- add scoped API keys ([#7](https://github.com/ostendorf-cloud/accounts-go/pull/7))
- add account confirmation and recovery mail ([#6](https://github.com/ostendorf-cloud/accounts-go/pull/6))
- add OpenID Connect sign-in and account linking ([#5](https://github.com/ostendorf-cloud/accounts-go/pull/5))
- add passkey registration and discoverable sign-in ([#4](https://github.com/ostendorf-cloud/accounts-go/pull/4))
- add TOTP and recovery codes ([#3](https://github.com/ostendorf-cloud/accounts-go/pull/3))
- add password accounts and browser sessions ([#1](https://github.com/ostendorf-cloud/accounts-go/pull/1))
