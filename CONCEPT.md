# Concept of accounts-go

## Purpose

Give a Go app email links, passwords, passkeys, OpenID Connect, authenticators and browser sessions that it can mount alongside
its own routes. The app keeps its database and decides who may enter.

## Users

Go developers integrate the library. People using their apps create accounts,
sign in, inspect their current account, sign out and change passwords.

## What it does

Apps can open signup, require an invitation or close signup. Authorized
people issue links by hand or email. A mailed invitation proves access to
the matching mailbox. A hand link proves no address. The app applies its
data in the transaction that records acceptance and any new account.
Existing users sign in before accepting. A preview spends nothing.
An app can enable scopes, such as one per organization. The app's policy
then decides who lists, creates and revokes the invitations of a scope,
whoever issued them. They outlive the issuer's account. Trusted server code
can create, list, revoke and import invitations without a session. An import
keeps the digest of the token text, so links already sent still work.

Apps can enable single-use sign-in links for previously confirmed addresses.
If signup is open, a link can create an admitted passwordless account and
confirm its address. An enrolled authenticator still requires a code.

A password signup creates an account and a session together. Login checks the
stored password. Signed-in users can add and list passkeys and remove one
if another sign-in method remains. A passkey identifies an existing account
without a username. A provider identifies an account by exact issuer and
subject. A new identity needs an available address and app admission.
Signed-in users can link and unlink identities. Trusted server code can
attach an identity that the app has verified itself to an existing account. Provider sign-in counts
as a first factor. People who confirm an authenticator need a fresh code
or an unused recovery code unless the passkey verified the user both at
registration and at this sign-in. Confirmation
ends other sessions. People can replace the authenticator or its recovery codes. Logout ends one session. Changing
the password ends all sessions. PostgreSQL stores credentials and session
digests. People can confirm their mailbox by email. Apps can enable
password recovery for confirmed addresses. A reset ends all sessions
and revokes every API key. It keeps second factors. Completed sign-ins to existing accounts can
trigger notices to confirmed addresses. The app runs migrations explicitly.

Credential changes and API key creation require a full sign-in within
ten minutes by default. Signup counts. Apps can set a different interval.
After that interval, people prove an existing credential and meet the current
factor policy for each change. A change to the authenticator ends the interval.

Apps can enable display names and profile pictures. People can edit or
clear either field. A new provider account can start with a name from
the provider. The app decides who can see each picture and includes
profile data in its own exports.

Signed-in users can create, list and revoke scoped API keys. Creation
shows the secret once. The app decides which channels and permissions a
scope allows. A key cannot start a session or manage accounts or keys.
An ordinary password change preserves keys.

Apps can let signed-in users delete their accounts after fresh authentication.
With mail and a confirmed address, the person also confirms through a link
that lasts 30 minutes. Until then the account works and the person can
withdraw. Without either, deletion takes effect at once. The app can refuse
with a reason before anything is disabled. Acceptance revokes every session and API key. The app retries cleanup by UUID.
Once cleanup succeeds, the library erases the account and releases its email,
passkeys and linked identities, and a last email tells the person. Only the UUID and lifecycle timestamps remain.

## What it does not do

The app controls who may invite people, tenant membership and authorization because a
valid account alone grants no business permissions. It owns presentation,
language, retention and deployment. A password or provider claim alone proves no mailbox ownership.
The app supplies encryption keys and displays recovery codes.
The app renders and delivers email. The app schedules cleanup and handles external revocation.
The library stores no provider tokens, so deletion does not revoke access at Apple.

## Basics

- An account UUID is stable across changes of address or credentials.
- Apps check admission at signup, login and each authenticated request.
- A session and its CSRF proof use independent random values.
- Credential changes and revocations share one transaction.
- The [HTTP contract](api/openapi.yaml) is relative to the app mount point.
  Compatibility starts at 1.0.0.
