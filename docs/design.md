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

Stop traffic before rollback. The first rollback moves passkey tables
into accounts_go_passkey_rollback. The second moves factor tables into
accounts_go_totp_rollback. The third moves the foundation tables. Run Migrate
and restore keys before resuming. Older password-only binaries must never
serve enrolled accounts.

## Passkeys

1. Run Migrate. Reserve public.passkey_credentials, public.passkey_ceremonies
   and accounts_go_passkey_rollback. Use one RP ID per store. Keep that ID
   stable so authenticators can find existing credentials.
2. Call WithPasskeys on the service from New or NewWithTOTP. Use the returned
   service. Without this call the handler has no passkey routes. Set all
   PasskeyConfig fields as in the [example](../examples/basic/main.go).
   Use an RP ID such as `example.org`, a display name such as `Example`,
   exact origins such as `https://app.example.org` and a distinct cookie
   name such as `__Host-passkey`. Mount a handler for each trusted origin.
   Limit the `passkey` attempts by client at login begin and finish.
3. Sign in. Send the session cookie and CSRF proof on both registration
   requests. Call BeginRegistration with an empty body. Convert the
   returned publicKey with PublicKeyCredential.parseCreationOptionsFromJSON.
   Pass the result as publicKey to navigator.credentials.create. The browser
   must create a resident credential and verify the user. The request asks
   for no attestation. Send the credential's toJSON() result to FinishRegistration.
4. Call ListPasskeys to see IDs and creation times. HTTP returns up to 64
   items by default. Set limit from 1 to 64. Pass next_cursor as cursor
   for each following page until next_cursor is empty. To sign in after logout,
   call BeginPasskeyLogin. Convert publicKey with parseRequestOptionsFromJSON
   and call navigator.credentials.get without a username. Post the credential
   JSON to FinishPasskeyLogin. Only 200 starts a session. If TOTP is active,
   verification at enrollment and in this assertion satisfies both factors.
   Otherwise an enrolled account receives 202. Use CompleteLogin as above.
5. Call RemovePasskey with the ID and CSRF proof. A password or another
   passkey must remain. Authenticator and recovery codes do not count.
   A 409 leaves the credential in place. Removal invalidates pending
   challenges for that key.

Complete each ceremony within five minutes in the same browser and origin.
Registration also requires the same session. A new begin replaces the
HttpOnly ceremony cookie. A finish spends it even on failure. Retry from
begin. Finish accepts up to 64 KiB. See the [HTTP contract](../api/openapi.yaml).

Custom stores implement PasskeyStore. Save only the browser cookie digest.
Use the 16 raw account UUID bytes as the handle. Decode unpadded base64url
IDs to bytes. Preserve COSE public keys, transports, 16-byte AAGUIDs,
attestation type, timestamps and backup flags. Set uv_initialized only for
known verified enrollment. Accept two zero counts or a strict increase.
Under the account lock, verify the current key and save the count and
backup state with the session or challenge. For passkey challenges,
password_digest holds a binding to the credential ID, key and creation
time. Recheck that binding before spending a second factor.

## Planned extensions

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
