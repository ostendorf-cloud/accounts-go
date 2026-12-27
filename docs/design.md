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

## Authenticator setup

1. Run Migrate before starting the new binary. Upgrade every replica and
   client before enabling enrollment. Reserve public.totp_enrollments,
   public.totp_recovery_codes, public.totp_challenges and accounts_go_totp_rollback.
2. Pass an issuer such as `Example`, CurrentVersion such as `v1` and a
   concurrent Key lookup to NewWithTOTP. All three are required. Store each
   random 32-byte key outside PostgreSQL. Return nil for unknown versions.
   To rotate, distribute the new key before selecting its version for writes.
   Keep old versions while any enrollment or backup needs them.
3. Call BeginTOTP with the session and CSRF proof. Show the private URI only
   to the caller. A new setup replaces pending setup. Within ten minutes,
   call ConfirmTOTP in the same session with an authenticator code. Save the
   ten recovery codes offline when shown. Confirmation spends that step and
   revokes other sessions.
4. Handle Login's `*ChallengeRequired` with errors.As. On HTTP 202, keep the
   challenge in memory. It grants no access. Within five minutes, call
   CompleteLogin with the challenge and exactly one fresh code. Only 200
   sets cookies. Follow the [HTTP contract](../api/openapi.yaml). Never log
   bodies, challenges, codes or provisioning URIs.
5. Call DisableTOTP with the session, CSRF proof, current password and either
   code type. This retires the set and all outstanding challenges.

Five failed proofs lock both methods for 15 minutes across sessions and
replicas. Success or lock expiry resets the count. Replacing pending setup
preserves the limit. The app still limits password attempts.

## Storage and import

Custom stores implement TOTPStore to support second factors. Under the
account lock, Issue must refuse active factors even with New. Recheck the
password snapshot and live session before locking the enrollment. Commit
failed attempts on refusal. Spend proofs, consume challenges and insert
sessions atomically. Bind challenges to the enrollment and SHA-256 digest
of the stored password hash. See [store.go](../store.go).

Import 20 raw secret bytes encrypted with AES-256-GCM. Prefix the ciphertext
and tag with the 12-byte nonce. Use the 16 account UUID bytes as associated
data. Preserve the separate key version, confirmation time and highest spent
step. SHA-1 TOTP uses six digits and 30-second steps. The highest matching
step within one step either way must exceed the stored step.

Preserve used_at and SHA-256 digests of normalized recovery codes. Lowercase
ASCII, strip ASCII spaces and hyphens, map o to 0 and i or l to 1. New codes
have four groups of five Crockford characters. Two groups also work on import.

Stop traffic before rollback. One rollback moves only factor tables into
accounts_go_totp_rollback. A second moves the foundation tables. Run Migrate
and restore keys before resuming. Older password-only binaries must never
serve enrolled accounts.

## Planned extensions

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
