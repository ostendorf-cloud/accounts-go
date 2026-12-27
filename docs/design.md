# Integration and trust boundaries

The root package accounts owns the Go API. Internal packages own password
verification, session secrets, generated HTTP bindings and PostgreSQL queries.
The app provides a pgx pool, trusted browser origin, cookie names, lifetime,
attempt limiter and admission policy. Use Clock.Now for expiration tests.
Check invitations before signup and membership on each request. Use the UUID
for app data. Never grant membership solely from a self-asserted email.

## Storage

Store creates an account with its first session, finds credentials by trimmed
lowercase key, conditionally issues sessions, reads active sessions, revokes
one and replaces the password while revoking all. Every operation takes a
context. Lock the account before checking the observed hash and deletion state
again. Lock and recheck the authorizing session before a change. Deletion must
use the same lock order. Requests already authorized can finish, so recheck
membership inside sensitive app transactions.

Import UUIDs, email keys and PHC text unchanged. Leave passwordless accounts
and unknown verification times null. The app owns the pool and migration
schedule. Reserve public.accounts, public.sessions, accounts_go_version and
accounts_go_rollback for the library in a database with a trusted public
search path. Keep the app's migration history separate. Serialize migrations
with app deployment. Down moves tables into the rollback schema. Up restores
them. Stop traffic first and keep backups. Preserve merged migrations and add
new UTC timestamped files for changes.

## Risks

A generic login refusal and dummy verification reduce enumeration. Signup
conflicts still reveal registration and timing can vary. Limit attempts by
client and address across replicas and bound concurrent password work.
Enforce TLS, restrict accepted hosts and avoid logging bodies and cookies.
A database digest alone cannot act as a cookie. A stolen bearer cookie can
be replayed until expiry or revocation. Origin checks and a session-bound
CSRF header protect browser writes. Script injection can still act as the
user. Serve untrusted content on a separate hostname. Cookies span
ports, so reserve every HTTPS port on the cookie hostname for trusted
services. Use distinct `__Host-` names for the session and CSRF cookies.

## Planned extensions

- Store encrypted TOTP secrets with key versions and last accepted counters.
  Use an established library such as pquerna/otp. Hash single-use recovery
  codes separately and invalidate the set on regeneration.
- Use go-webauthn with UUID user handles, unique credential IDs, public keys,
  counters and expiring single-use challenges bound to origin and RP ID.
- Use go-oidc with state, nonce, PKCE and browser binding. Validate issuer,
  audience, signature and expiry. Store unique issuer and subject pairs.
  Require explicit authenticated linking for Google, Microsoft, Apple and
  generic providers. Email alone cannot link accounts. Microsoft claims do
  not prove mailbox ownership. Rotate Apple client secrets within six months.
  Calendar access needs separate consent.
- A future Mail adapter delivers by purpose and recipient. Bind confirmation
  and reset token digests to account, address, purpose and expiry. Consume
  once, revoke sessions on reset and send new sign-in notices separately.
- Store scoped API key digests, expiry and revocation times. Show keys once.
- Mark deletion and revoke sessions and keys in one transaction. Persist
  pending cleanup by stable UUID. Invoke an idempotent app hook outside the
  transaction, with retries and optional deferral under app retention rules.
