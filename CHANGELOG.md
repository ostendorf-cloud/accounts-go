# Changelog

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
