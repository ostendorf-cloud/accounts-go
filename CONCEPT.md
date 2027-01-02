# Concept of accounts-go

## Purpose

Give a Go app email links, passwords, passkeys, OpenID Connect, authenticators and browser sessions that it can mount alongside
its own routes. The app keeps its database and decides who may enter.

## Users

Go developers integrate the library. People manage their accounts in the app.

## What it does

Apps can open signup, require an invitation or close signup. Authorized
people issue links by hand or email. A mailed invitation proves access to
the matching mailbox. A hand link proves no address. The app applies its
data in the transaction that records acceptance and any new account.
Existing users sign in before accepting. A preview spends nothing.
Scoped invitations outlive their issuer. The app controls access per scope. Trusted server code
can create, list, revoke and import invitations without a session. Imported links keep working.

Apps can enable single-use sign-in links for previously confirmed addresses.
If signup is open, a link can create an admitted passwordless account and
confirm its address. An enrolled authenticator still requires a code.
A person can require specific passkeys after an email link, including an
invitation. Each selection and sign-in requires user verification. A separate
recovery code lets the person register a replacement and prove it before
signing in. An enrolled authenticator still applies. Standalone passkey
sign-in stays independent.
Apps can accept up to 100 addressed invitations together at first email signup.

A password signup creates an account and a session together. Login checks the
stored password. Signed-in users can add and list passkeys and remove one
if another sign-in method remains. A passkey identifies an existing account
without a username. Apps can require user verification for every assertion. A provider identifies an account by exact issuer and
subject. A new identity needs an available address and app admission.
Signed-in users can link and unlink identities. Trusted server code can
attach an app-verified identity or start a sign-in with it. Provider sign-in counts
as a first factor. People who confirm an authenticator need a fresh code
or an unused recovery code unless the passkey verified the user both at
registration and at this sign-in. Confirmation
ends other sessions. People can replace the authenticator or its recovery codes. Sessions can expire after inactivity. People can list live sessions and end one, all others or all sessions. Changing
the password ends all sessions. PostgreSQL stores credentials and session
digests. People can confirm their mailbox by email. Apps can enable
password recovery for confirmed addresses. A reset ends all sessions
and revokes every API key. It keeps second factors. Completed sign-ins to existing accounts can
trigger notices to confirmed addresses. The app runs migrations explicitly.

Credential changes and API key creation require a full sign-in within
ten minutes by default. Signup counts. Apps can set a different interval.
After that interval, people prove an existing credential and meet the current
factor policy for each change. A change to the authenticator ends the interval.

Apps can enable independent first, last and display names and a private
profile picture. People can edit or clear each field. Trusted adapters can
supply initial names and a picture on verified signup. Later sign-ins leave
edits intact. The app controls picture access, exports and the account
links shown for linked providers.

An app can register mobile clients for a user-selected HTTPS server.
After full system-browser sign-in the person confirms the client and account.
A one-time code with S256 PKCE opens a separate session. Each refresh
replaces both opaque credentials. Reusing an old refresh ends that session.
The app can authenticate product requests and offer current account and
profile access. Credential changes, API keys and deletion stay in the browser.

Signed-in users can create, list and revoke scoped API keys. Creation
shows the secret once. The app decides which channels and permissions a
scope allows. A key cannot start a session or manage accounts or keys.
An ordinary password change preserves keys.

Operators can confirm deletion without email under the same policy.
Users can request deletion after fresh authentication.
With mail and a confirmed address, the person also confirms through a link
that lasts 30 minutes. Until then the account works and the person can
withdraw. Without either, deletion takes effect at once, but only after the
person proved a password, passkey or linked provider for this request. A
person who has none of these can ask for the link with a recent full sign-in.
That sign-in alone never disables the account. The app can refuse
with a reason before anything is disabled. Acceptance revokes every session and API key. The app retries cleanup by UUID.
Once cleanup succeeds, the library erases the account and releases its email,
passkeys and linked identities, and a last email tells the person. Only the UUID and lifecycle timestamps remain.

## What it does not do

The app controls who may invite people, tenant membership and authorization because a
valid account alone grants no business permissions. It owns presentation,
language, retention and deployment. A password or provider claim alone proves no mailbox ownership.
Apps can trust a provider for matching invitations at signup.
The app supplies encryption keys and displays recovery codes.
The app delivers email, schedules cleanup and handles other external revocations.
Apps can use [mailrender](mailrender) for matching HTML and plain text
account and product emails. Each app chooses the brand, trusted logo,
language, wording, date formats, subject and sending policy.
Optionally the library encrypts Apple refresh tokens and retries revocation
for seven days after accepting deletion.

## Basics

- An account UUID is stable across changes of address or credentials.
- Apps check admission at signup, login and each authenticated request.
- A session and its CSRF proof use independent random values.
- Credential changes and revocations share one transaction.
- The [HTTP contract](api/openapi.yaml) is relative to the app mount point.
  Compatibility starts at 1.0.0.
