# Integration and trust boundaries

The root package accounts owns the Go API. Internal packages own password
verification, session secrets, generated HTTP bindings and PostgreSQL queries.
The app provides a pgx pool, trusted browser origin, cookie names, lifetime,
attempt limiter and admission policy. Use Clock.Now for expiration tests.
Check membership on each request. Use the UUID
for app data. Never grant membership solely from a self-asserted email.

## Browser sessions

Set Config.IdleTimeout to `7 * 24 * time.Hour` for seven days of inactivity.
Zero disables tracking. Choose at least ten minutes and at most Lifetime.
Custom stores need IdleSessionStore. Upgrade every replica first. Older
versions record no use. Sessions without a record count from creation
and may end immediately when you enable the limit. Activity is recorded
with 1% tolerance after admission and any CSRF check. Use CurrentPassive
for polling and event streams. Activity leaves cookie expiry, absolute
lifetime and fresh authentication unchanged.

The PostgreSQL store drops fractions of a microsecond from Grant.ExpiresAt.
Current and CurrentPassive reject the session at that stored deadline.
For example, if Grant.ExpiresAt is `12:00:00.123456987`, the session expires
at `12:00:00.123456`.

The browser sends both SameSite=Lax cookies on the first top-level GET
from an external link. Both use Path=/ without a Domain.
On HTTPS both use Secure.
Only the session is HttpOnly. Expires records the fixed UTC deadline.
Max-Age counts whole seconds left. Reads never extend the absolute deadline.
Signing in again issues fresh values. The server enforces revocation
and expiry. Logout, password change and accepted deletion clear both
values with a past Expires date and Max-Age=0. The same applies when
less than a second remains.

Require one exact Origin on writes and check the CSRF cookie and header
against the session for authenticated changes. The only GET that changes
state is `/v1/oidc/{provider}/callback`. It can sign in, link an identity
or issue a credential or deletion challenge. Links and proofs depend on
the original session. The Secure HttpOnly host proof at / uses the same
expiry rules with a five-minute deadline. In direct mode only a match on provider, state
and browser proof consumes the attempt and clears the cookie, even on
denial or exchange failure.

## List and end local sessions

GET `/v1/sessions?limit=10` with the session cookie. ListSessions checks
admission and reads the caller and live sessions in one snapshot. Polling
leaves idle deadlines unchanged. Each item shows UTC creation, last use
(creation until first recorded use), absolute expiry and whether it is the
caller. The list excludes revoked, expired and idle sessions.

Use 1 to 64 items per page (default 64). Send the opaque next_cursor as
cursor until empty. Creation time and a stable tie breaker determine newest
first order. Touching a session leaves its position unchanged. Each request
gets a new snapshot. A malformed or foreign cursor returns 400 invalid.
A missing or dead session returns 401 unauthorized. Admission or proof
failure returns 403 forbidden.

To keep this browser signed in, POST `/v1/sessions/logout-others` without
a body. Send the trusted Origin, session and CSRF cookies and matching
X-CSRF-Token. LogoutOthers rechecks the caller under lock and ends every
other browser and phone session of the account. The empty 204 response
has Cache-Control `private, no-store` and no Set-Cookie. Keep both cookies.
API keys remain valid. Phone access and refresh tokens stop working.
Pending mobile codes from revoked browsers fail. A valid code from this
browser can still start a new phone session.

Custom stores can implement LogoutOthersStore. Wrappers must forward
RevokeOtherSessions explicitly. Without this capability, LogoutOthers
returns ErrInvalid. Listing sessions and LogoutAll still work with
SessionManagementStore alone.

POST `/v1/sessions/logout-all` without a body. Send the trusted Origin,
session and CSRF cookies and matching X-CSRF-Token. LogoutAll rechecks the
caller under lock, then revokes all local sessions for that account.
Access tokens, refresh tokens and pending mobile codes stop working. HTTP
204 clears both cookies. API keys and provider sessions remain usable.
DELETE `/v1/sessions/current` still ends one session. Neither operation
accepts a bearer key as proof. Custom stores implement SessionManagementStore
for listing and logout-all. Missing capabilities return ErrInvalid.

## Password sign-in on localhost

For an app at `http://localhost:3000`, mount the handler returned by
`Handler("http://localhost:3000", "wishlist_session", "wishlist_csrf")`
on the API at `http://localhost:8080`. Compatible existing sessions can
keep their cookie names. Use plain HTTP only on loopback. The session
and CSRF cookies then omit Secure. Choose distinct names without the
`__Host-`, `__Secure-` or `__Http-` prefix in any case. Use the same
hostname for both ports. Cookies span ports, so trust every service on
that hostname.

Use `fetch` with `credentials: "include"`. For authenticated writes, copy
the readable CSRF cookie into `X-CSRF-Token`. Each write needs exactly one
`Origin` matching the browser's serialized app origin, including the
lowercase hostname and port. The API port fails this check. In the app,
handle CORS preflights and allow credentials only for that exact origin.
Send `Vary: Origin`.

Built-in OIDC needs an HTTPS redirect under the configured browser origin.
Include the mount prefix and route the callback to the handler through a
proxy on the app origin if needed. Apple requires a registered domain
and a Secure SameSite=None proof cookie. `WithPasskeys` requires HTTPS
even on localhost. Put the exact page origin, such as
`https://localhost:3000`, in `Origins`. Use `localhost` without a port
as the RP ID.

## Storage

Store creates an account with its first session, finds credentials by trimmed
lowercase key, conditionally issues sessions, reads active sessions, revokes
one and replaces the password while revoking all. Every operation takes a
context. Lock the account before checking the observed hash and deletion state
again. Lock and recheck the authorizing session before a change. Deletion must
use the same lock order. Requests already authorized can finish, so recheck
membership inside sensitive app transactions.

Import UUIDs, email keys and PHC text unchanged. Leave passwordless accounts
and unknown verification times null. The app owns the pool and migration schedule.

## PostgreSQL storage

Choose one installation for every replica, worker and operator tool.
The example uses a single owner pool for local testing. In production,
use separate pools in the same database.

```go
storage := accounts.PostgresConfig{}
if err := storage.Migrate(ctx, migrationPool); err != nil {
    return err
}
store, err := storage.NewPostgres(pool)
if err != nil {
    return err
}
```

`Schema` is a string. The empty string selects `accounts_go` with history
in `accounts_go.accounts_go_version`. For `accounts.PostgresConfig{Schema: "members"}`,
history lives in `members.accounts_go_version`. Each store keeps its selection.
Queries leave the search path alone. Use a trusted path for database functions.
An app can keep its own populated `public.accounts` and use the same pool.

Use 1 to 42 lowercase ASCII letters, digits or underscores, starting with
a letter. The limit leaves room for rollback names. Avoid PostgreSQL 16
keywords, `information_schema`, prefixes `pg_` and `ag_rb_`, and names
starting with `accounts_go_` and ending in `_rollback`. Spaces, quotes
and dots fail validation. The feature sections use the default names.
For custom schemas replace the table qualifier and the `accounts_go`
part of `ag_rb_accounts_go_<version>` with your schema.

The package functions NewPostgres, Migrate, Rollback and RevokeAccountAPIKeys
use `public`, as does `accounts.PostgresConfig{Schema: "public"}`.
They share `public.accounts_go_version` and the legacy rollback names below.
Before upgrading, verify that the history table is in `public`. Older
versions used the migration role’s `search_path`. If the history is in
another schema, stop and resolve the mismatch before running Migrate.
Selecting a new schema creates a separate installation on Up. No data moves
automatically. Serialize deployments. Migrate applies outstanding versions
even out of order. Stop traffic and workers before each one-step Rollback.
Keep them stopped until Migrate restores all tables and factor enforcement.

### Database roles

The app provisions roles. Give the migration owner database CREATE for
the active and rollback schemas. Only that owner should create objects there.

```sql
GRANT CREATE ON DATABASE example TO accounts_owner;
```

Run Migrate as accounts_owner before serving traffic. For legacy storage,
also grant that owner CREATE and USAGE on public. As the owner, apply
[the serving grants](serve.sql) for accounts_app after migration.
They grant schema USAGE and table-specific DML. Give app tables separate
grants. Check inherited rights and default privileges before deployment
and after upgrades. Exclude DDL, history, its sequence and all rollback
schemas from serving access, including through PUBLIC. Moved tables retain
grants. New tables need explicit grants. Avoid blanket default privileges.

### Move an existing installation

1. Stop all replicas, workers and migration jobs. Back up the database
   and check that you can restore it. Verify the migration owner, history
   and library tables against [move.sql](move.sql). An accounts table
   alone proves nothing. Run the package function Migrate in public to
   restore any pending rollback and upgrade to version 20261231230200.
2. As the owner, run `psql -X -v ON_ERROR_STOP=1 -f docs/move.sql` from
   the repository root. The transaction requires a free destination.
   It checks owners, columns and history, moves the listed tables with
   their indexes and constraints and verifies table and sequence identities
   before commit. On failure roll back any open transaction and resolve
   the mismatch before retrying.
3. Apply the serving grants. Verify history, app foreign keys, login and
   an existing session. Switch all callers together, including transaction
   helpers, to the zero value before resuming.
4. To reverse the move, stop traffic and jobs again. While all original
   names remain free, move the same inventory back in one transaction
   with `ALTER TABLE accounts_go.accounts SET SCHEMA public` and the
   corresponding statements for every other table including history.
   In that transaction, reverse the ALTER FUNCTION and EXECUTE statements
   in move.sql as well. Swap public and accounts_go in both statements
   so the trigger function moves back and refers to public.email_sign_ins.
   Verify grants and identities before commit. Switch all callers back
   together. If reversal fails, roll back and restore the backup before
   resuming.

## Risks

A generic login refusal and dummy verification reduce enumeration. Signup
conflicts still reveal registration and timing can vary. Limit attempts by
client and address across replicas and bound concurrent password work.
Outside loopback, enforce TLS. Restrict accepted hosts and avoid logging bodies and cookies.
A database digest alone cannot act as a cookie. A stolen bearer cookie can
be replayed until expiry or revocation. Origin checks and a session-bound
CSRF header protect browser writes. Script injection can still act as the
user. Serve untrusted content on a separate hostname. Cookies span
ports, so reserve every port on the cookie hostname for trusted
services. On HTTPS, use distinct `__Host-` names for the session and CSRF cookies.

## Sign-in methods

For a closed installation with one provider, configure WithOIDC first.
Set OIDCProvider.DisplayName to a label such as Work. A blank label uses
the provider ID. Call WithSignInPolicy with DisablePasswordLogin and
DisableSignup set to true. Keep the returned service and call Handler on it.
Configure WithPasskeys before applying the policy if you use passkeys.

Both switches default to false. Disabling password login requires email sign-in,
passkeys or a usable provider at startup. It also blocks pending password challenges.
Either switch blocks password signup with 403. Closing signup also gives
unknown provider identities the usual 401. Existing links still allow login
and signed-in people can link more identities. Password changes, proof
and mail recovery keep their own rules.

SignInMethods and GET `/v1/sign-in-methods` ignore credentials. They list
usable providers by ID and report signup independently of password login.
Password reset requires mail with PasswordReset enabled. Admission and
attempt limits still apply when you sign in.

Each provider has a `kind`, for example to choose a logo. The library derives
`google`, `apple` and `microsoft` from the issuer. A provider with
OIDCProvider.Kind set to `keycloak` has the kind `keycloak`. Every other
provider has the kind `oidc`. Linked identities show the same `kind`.
More kinds can follow. Treat an unknown or missing value like `oidc`,
so that a new kind does not break an older web app.

Call AccountSignInMethods or GET `/v1/accounts/current/sign-in-methods`
with a live session. Each page shows whether a password hash exists and
counts unused codes for the confirmed authenticator, even during replacement.
Links follow attachment time, issuer and subject in ascending order.
Choose a limit from 1 to 64. HTTP defaults to 64. Omit cursor at first,
then pass next_cursor unchanged until it is empty. Restart if the cursor
link disappears. Each page reflects one snapshot.

The email records the valid provider claim at attachment. Missing, invalid
and legacy claims give null. Later logins leave it unchanged. Unlink and
account cleanup erase it. A removed provider gives null and prevents unlink.
An expired provider still identifies the link. To unlink, send the configured
provider ID and exact subject with fresh proof. Keep subjects out of logs
and URLs. The removable flag considers all pages. The locked write returns
409 if no enabled, usable password, passkey, verified email sign-in
or other provider link remains.

### Deploy the policy

Stop traffic and reserve accounts_go.oidc_identity_emails and
ag_rb_accounts_go_20261228002200. Run Migrate after the credential
authorization migration. Keep traffic stopped through rollback and restore.
Upgrade every replica before enforcing the same switches on all of them.

For custom stores, implement Store.SignInSnapshot with a live session and
active account check in one consistent read. Store the optional email in
LinkIdentity and CreateIdentity. Check SignInPolicy under lock in
FinishChallenge. Use FirstFactors in UnlinkIdentity and RemovePasskey.
The latter replaces RemoveWithIdentities. Evaluate issuers after locking
and check MethodSnapshot.Remains after removal.

## Authorize a credential change

By default, you can create an API key up to ten minutes after the stored
sign-in time. The PostgreSQL store drops fractions of a microsecond
from that time. The check uses the full precision of Clock.Now.
Set `cfg.FreshAuthMaxAge = 3 * time.Minute` for three minutes.
This time.Duration defaults to ten minutes at zero. New rejects negative
values. Signup counts. If sign-in requires another factor, time starts
when you complete it. A change to the authenticator cancels freshness
even for the session you keep.

1. Pass `CredentialProof{}` as the last argument to start a registration,
   link or authenticator setup, remove a passkey, unlink an identity,
   set a password, disable TOTP, replace recovery codes or create a key.
   Keep the session and CSRF proof. Browser writes also need the exact
   Origin, both cookies and X-CSRF-Token.
2. On ErrFreshAuthenticationRequired or HTTP 403 with
   `fresh_authentication_required`, retry with the current password
   in CredentialProof.Password or JSON `current_password`. Keep the new
   password separate. Even during the interval, any proof you send must
   be valid. A retry authorizes one operation and leaves the interval unchanged.
3. For an account without a password, use an existing passkey or linked
   provider. Choose the operation from the [contract](../api/openapi.yaml),
   for example `create_api_key`. Call BeginCredentialPasskey and
   FinishCredentialPasskey or StartCredentialOIDC and CompleteOIDC.
   Use the same browser steps as for deletion under
   `/v1/accounts/current/credential-changes`. The provider must sign
   auth_time within the flow. CompleteOIDC returns a *CredentialChallenge
   error. In direct mode the callback returns 202 with the challenge.
   In redirect mode the callback returns 303 and the result POST returns
   202 with the challenge. Send it in CredentialProof.Challenge
   or JSON `challenge` in the same session before five minutes elapse
   from the start. Deletion needs its own proof, except for the emailed link
   described under [Delete with a recent sign-in](#delete-with-a-recent-sign-in).
4. If enrolled, add a fresh code in CredentialProof.Factor or JSON
   `totp_code` or `recovery_code`. You can omit it when the existing
   passkey verified the user at enrollment and assertion.
5. Finish registration or linking within five minutes of starting it.
   Confirm a new authenticator within ten minutes with its own code.
   These deadlines apply even if the sign-in interval ends. The old
   authenticator and codes work until confirmation. RegenerateRecoveryCodes
   replaces all codes at once. Save them when shown.
6. Use ChangePassword for a first password too. It ends all sessions.
   For fixed issuers, pass the configured provider ID and exact subject to UnlinkOIDC.
   Keep a usable password, passkey, verified email sign-in or configured identity.

### Upgrade before serving

This pre-1.0 change breaks Go and store signatures. Stop traffic, reserve
accounts_go.credential_authorizations and ag_rb_accounts_go_20261227215002
and run Migrate. Upgrade all replicas and clients together. Old writers
lack these checks. Existing sessions can still read data but require proof
for changes. Restart pending registrations, links and setups. Keep traffic
stopped throughout rollback and restore.

In a custom store, record full sign-in with session insertion. Lock the
active account and original session before reading the clock. Recheck
ownership, expiry, revocation, credential and factor policy. Spend proofs
in the transaction that writes the change or authorizes a single ceremony.
Bind it to the operation, credential and session. Recheck and consume it
at completion. Invalidate pending proofs when credentials disappear and
all sign-in markers when factor policy changes. Commit failed attempts
even on refusal. Store only digests of challenges. Keep proofs out of
URLs and logs.

## Authenticator setup

1. Run Migrate before starting the new binary. Upgrade every replica and
   client before enabling enrollment. Reserve accounts_go.totp_enrollments,
   accounts_go.totp_recovery_codes, accounts_go.totp_challenges and ag_rb_accounts_go_20261227101552.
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
5. Call DisableTOTP with the session, CSRF proof and CredentialProof. This retires the set and all outstanding challenges.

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

Stop traffic and workers before rollback. Each Rollback undoes the last
migration Goose applied. To check the next three steps, run this query
in the selected schema. Replace `public` with your schema name.

```sql
SELECT version_id FROM public.accounts_go_version ORDER BY id DESC LIMIT 3;
```

The table shows the rollback order for a fresh installation. If you added
email sign-in after Microsoft imports, Rollback moves email_sign_ins before
microsoft_identity_imports.

| Step | Tables | Default rollback schema | Rollback for public |
| --- | --- | --- | --- |
| 1 | email_passkey_policies, email_passkey_selections, email_passkey_codes, email_passkey_challenges | ag_rb_accounts_go_20261231230200 | accounts_go_email_passkeys_rollback |
| 2 | No change to the active schema | None | None |
| 3 | account_profiles (first_name, last_name), oidc_returns (seed fields) | ag_rb_accounts_go_20261229174612 | accounts_go_profile_seed_rollback |
| 4 | mobile_authorizations, mobile_tokens | ag_rb_accounts_go_20261229170005 | accounts_go_mobile_rollback |
| 5 | apple_refresh_tokens, oidc_returns (refresh_key_version, refresh_ciphertext) | ag_rb_accounts_go_20261229015000 | accounts_go_apple_tokens_rollback |
| 6 | sessions.last_used_at, oidc_returns.email_verified | ag_rb_accounts_go_20261229011000 | accounts_go_session_use_rollback |
| 7 | Deletion links in account_mail_tokens | ag_rb_accounts_go_20261229002500 | accounts_go_deletion_links_rollback |
| 8 | Scoped and server rows of the invitation tables | ag_rb_accounts_go_20261229000500 | accounts_go_scoped_invitations_rollback |
| 9 | invitations, invitation_acceptances, invitation_flows | ag_rb_accounts_go_20261228183904 | accounts_go_invitations_rollback |
| 10 | microsoft_identity_imports | ag_rb_accounts_go_20261228154000 | accounts_go_microsoft_identity_imports_rollback |
| 11 | email_sign_ins | ag_rb_accounts_go_20261228140000 | accounts_go_email_sign_ins_rollback |
| 12 | oidc_returns | ag_rb_accounts_go_20261228135800 | accounts_go_oidc_returns_rollback |
| 13 | account_profiles | ag_rb_accounts_go_20261228134532 | accounts_go_account_profiles_rollback |
| 14 | oidc_identity_emails | ag_rb_accounts_go_20261228002200 | accounts_go_identity_emails_rollback |
| 15 | credential_authorizations | ag_rb_accounts_go_20261227215002 | accounts_go_credential_authorizations_rollback |
| 16 | account_deletions, deletion_challenges | ag_rb_accounts_go_20261227173200 | accounts_go_account_deletions_rollback |
| 17 | api_keys | ag_rb_accounts_go_20261227135804 | accounts_go_api_keys_rollback |
| 18 | account_mail_tokens | ag_rb_accounts_go_20261227114539 | accounts_go_mail_rollback |
| 19 | oidc_identities and oidc_attempts | ag_rb_accounts_go_20261227111927 | accounts_go_oidc_rollback |
| 20 | Passkey tables | ag_rb_accounts_go_20261227104136 | accounts_go_passkey_rollback |
| 21 | TOTP tables | ag_rb_accounts_go_20261227101552 | accounts_go_totp_rollback |
| 22 | Foundation tables | ag_rb_accounts_go_20261227083824 | accounts_go_rollback |

Use the library with migration 20261231230200 throughout rollback and
restore. Step 2 preserves the data of 0.8.0. From step 3 onward a foreign
key deletes the saved names when their profile is removed. Recheck grants
after Migrate.

Step 3 sets aside populated fields by row UUID. Migrate restores only
surviving rows. It fails if the saved fields no longer satisfy the checks.
Keep the backup intact while resolving a conflict.

Step 8 moves only invitations that have a scope or no issuer, with their
acceptances and flows. Your other invitations stay usable. Migrate restores
the rows. If their issuer or recipient was erased in the meantime, that
reference is empty afterwards.

Run Migrate and restore keys before resuming. Older password-only binaries must never
serve enrolled accounts.

## Use HTTP on a development machine

Leave `Config.AllowLoopbackHTTP` (bool) at its default of false on every
server. Only on your development machine, set it to true to use
`http://localhost:3000/invite` as the destination in WithInvitations or
`http://localhost:9000` as the exact issuer in SignInVerifiedIdentity and
AttachOIDCIdentity. HTTP accepts only ASCII `localhost` in any letter case,
IPv4 addresses in `127.0.0.0/8` and IPv6 `[::1]`, with an optional port.
The service never looks up the host. Browser origins, cookies, passkey
origins and the HTTPS requirements of WithOIDC stay the same.

## Passkeys

For new installations set PasskeyConfig.RequireUserVerification to true.
Sign-in, deletion and credential changes then require user verification
at the device. The default is `preferred`. Before switching to `required`,
give passwordless users whose keys cannot verify them another way to sign
in. Even a valid authenticator code cannot replace required verification.

1. Run Migrate. Reserve accounts_go.passkey_credentials, accounts_go.passkey_ceremonies
   and ag_rb_accounts_go_20261227104136. Use one RP ID per store. Keep that ID
   stable so authenticators can find existing credentials.
2. Call WithPasskeys on the service from New or NewWithTOTP. Use the returned
   service. Without this call the handler has no passkey routes. Set all
   PasskeyConfig fields as in the [example](../examples/basic/main.go).
   Use an RP ID such as `example.org`, a display name such as `Example`,
   exact origins such as `https://app.example.org` and a distinct cookie
   name such as `__Host-passkey`. Mount a handler for each trusted origin.
   Limit the `passkey` attempts by client at login begin and finish.
3. Sign in. Send the session cookie and CSRF proof on both registration
   requests. Call BeginRegistration with proof if required. Convert the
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
5. Call RemovePasskey with the ID and CSRF proof. Another enabled and usable
   sign-in method must remain. Authenticator and recovery codes do not count.
   A 409 leaves the credential in place. Removal invalidates pending
   challenges for that key.

Complete each ceremony within five minutes in the same browser and origin.
Registration also requires the same session. A new begin replaces the
Strict HttpOnly ceremony cookie. A rejected Origin leaves it intact.
Once Origin passes, a finish spends it even on failure. Retry from begin.
Finish accepts up to 64 KiB. See the [HTTP contract](../api/openapi.yaml).

Custom stores implement PasskeyStore. Save only the browser cookie digest.
Use the 16 raw account UUID bytes as the handle. Decode unpadded base64url
IDs to bytes. Preserve COSE public keys, transports, 16-byte AAGUIDs,
attestation type, timestamps and backup flags. Set uv_initialized only for
known verified enrollment. Accept two zero counts or a strict increase.
Under the account lock, verify the current key and save the count and
backup state with the session or challenge. For passkey challenges,
password_digest holds a binding to the credential ID, key and creation
time. Recheck that binding before spending a second factor.

### Record a rejected counter

By default, `PasskeyConfig.CounterRejected` is nil. To record refusals,
assign a function with this signature before calling WithPasskeys.

```go
func(ctx context.Context, accountID uuid.UUID, credentialID string)
```

For example, if the stored count is 7 and a valid assertion returns 6,
the service calls your function once. It passes the request context, the
account UUID and Passkey.ID in unpadded base64url. The call runs after
rollback and finishes before FinishPasskeyLogin, FinishCredentialPasskey
or FinishDeletionPasskey returns ErrUnauthorized. The browser still gets
401 `unauthorized`. An expired assertion or a bad signature produces no
report. A counter that stops increasing can indicate a copied passkey.
It cannot prove that someone copied the key.

For custom storage, call PasskeyAttempt.Verify with the locked key and
its current count. Then check both the ceremony and operation deadlines.
On expiry, return ErrUnauthorized. Otherwise, if verification fails,
roll back, release the connection and propagate the verification error.

## OpenID Connect

1. Run Migrate and reserve accounts_go.oidc_identities, accounts_go.oidc_attempts
   and ag_rb_accounts_go_20261227111927. Give every replica the same settings.
   Call WithOIDC on the service before Handler and keep its return value.
   Without it, the routes are absent. Discovery runs during setup.
2. Choose a unique lowercase provider ID such as `work`. Register the exact
   callback `https://app.example.org/auth/v1/oidc/work/callback` when
   mounting at `/auth`. Use the handler origin and include your mount prefix.
   Supply the web client ID, secret and either `client_secret_basic` or
   `client_secret_post`. Use one client per exact HTTPS issuer. Configure
   only trusted discovery servers with RS256 keys.
3. Limit `oidc` starts and callbacks by client. Post the provider ID as
   JSON with the app Origin to the login or link start in the
   [contract](../api/openapi.yaml). Follow the returned URL in that browser.
   Keep the separate Secure HttpOnly host cookie. A new start replaces it.
   Complete within five minutes. Exclude query strings, form bodies,
   cookies and provider responses from logs.
4. Handle 200 as login and 202 with CompleteLogin as for passwords.
   Provider login always requires the enrolled second factor. Admit
   receives the stored account or the proposed UUID and address. The
   exact issuer and subject identify the account even if email changes.
   New accounts have no password and no verified address. Missing, invalid
   or reserved addresses prevent signup. To link, sign in first, start
   with the session and CSRF proof, then complete before logout. A 204
   keeps the original session and address.
5. For custom stores implement OIDCStore. Save digests of state, nonce and
   browser proof plus the short-lived verifier. Consume once before exchange.
   Serialize grants, identity ownership and last-method checks under the
   account lock. Recheck the original session for links. For pending login,
   bind the challenge to the identity and recheck ownership at completion.
   Keep client secrets and provider tokens out of PostgreSQL. The only
   exception is the encrypted refresh token for [Apple revocation](#apple-revocation).

Google uses `https://accounts.google.com`. For Keycloak use the realm issuer,
for example `https://id.example.org/realms/work`, and set OIDCProvider.Kind to
`keycloak`. The field is optional. WithOIDC fails for any other value and for
`keycloak` with a Google, Microsoft or Apple issuer. By default, sign-in requests openid
and email. Calendar access needs
separate consent.

Apple uses `https://appleid.apple.com`, `client_secret_post` and a signed
ES256 client secret. Supply its public verification key as AppleKey.
Rotate within six months (at most 180 days here) and rebuild the service.
Apple uses form_post with its own Origin and a SameSite=None browser
proof. This flow has no PKCE for Apple. All other providers must enforce
S256 and return by GET with a SameSite=Lax proof.

### Sign in an identity your app verified

Rate limit your callback. Bind it to this browser using state and PKCE
where available. Verify the fresh ID token's signature, issuer, audience,
expiry and nonce. Check that the organization configured this provider,
owns the domain and that the provider verified the address.

Call SignInVerifiedIdentity with the exact issuer and subject. This needs
OIDCStore and works without WithOIDC. Known identities need no email.
For new accounts supply an available address. Set AllowSignup only if
the organization authorizes signup even when public signup is restricted.
An existing address never selects an account. Resolve Microsoft imports
through the built-in provider flow.

Pass a ChallengeRequired privately to CompleteLogin. Keep challenges out
of URL queries and logs. After the grant, complete memberships in a way
that is safe to repeat and call SetSessionCookies with the Handler settings.

### Provider address proof

In Admit, ProviderEmailVerified reports whether a built-in provider
vouches for the account address and whether this is a provider login.
Only a valid matching `email` counts. Claim names are case-sensitive.

| Provider | Claim | Accepted JSON values |
| --- | --- | --- |
| Microsoft | `xms_edov` | `true`, `"true"`, `1`, `"1"` |
| Google, Apple | `email_verified` | `true`, `"true"` |
| Other | `email_verified` | `true` |

Request `xms_edov` in the Microsoft app registration. Microsoft login
ignores `email_verified`. Enable OIDCProvider.TrustEmail only for providers
authoritative for their addresses. A matching hand invitation then needs
no separate confirmation at provider signup. Email sign-in, password
reset and deletion links still require mailbox proof. Cleanup removes
accepted invitations addressed to the account even without mailbox proof.

### Attach a verified identity from the server

An app may check ID tokens itself, for example with one provider for each
organization. AttachOIDCIdentity links such an identity to an existing
account. It needs no session and works without WithOIDC. It creates no
session either.

Call it only when all of these are proven:

- The app validated an ID token from a provider it trusts for this
  organization. Issuer and subject come from that token.
- The provider verified the address.
- The organization has proven that it owns the domain of the address.
- The account already belongs to the organization.

An address match alone is never enough. Whoever controls the provider could
otherwise take over any account.

Pass an empty address to save none. A repeated call for the same account
succeeds and changes nothing. ErrConflict means that another account holds
the identity, even one that waits for deletion, or that an open Microsoft
import reserves it. Such an import is converted at the next sign-in.
ErrUnauthorized means that the account is missing or deleted. Record the call
in the audit log of your app.

Custom stores implement the optional IdentityAttachStore. Without it the
method returns ErrForbidden.

### Microsoft personal and work accounts

Set OIDCProvider.Issuer to `https://login.microsoftonline.com/common/v2.0`
for both account types. Replace `common` with `organizations` for work or
school accounts, `consumers` for personal accounts, or a single tenant UUID.
The personal tenant is `9188040d-6c67-4c5b-b112-36a304b66dad`.
For example, restrict common to two tenants with this field.

```go
MicrosoftTenants: []string{
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    "9188040d-6c67-4c5b-b112-36a304b66dad",
},
```

Omit MicrosoftTenants to accept every tenant of the authority. Use canonical
lowercase UUIDs. WithOIDC rejects empty lists, incompatible tenants and
overlapping providers. Discovery uses the configured authority. The signing
key and signed tenant must match the concrete issuer. Both direct login and
redirect redemption use that issuer and the exact subject. Restart after
changing tenant policy. Confirm mailbox ownership separately.

For aliases, copy issuer and subject from AccountSignInMethods into Identity
for UnlinkOIDCIdentity. POST this JSON to `/v1/accounts/current/oidc/unlink`
with the same session, Origin, CSRF and fresh proof as other credential changes.

```json
{
  "provider": "work",
  "issuer": "https://login.microsoftonline.com/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/v2.0",
  "subject": "person"
}
```

A missing or invalid alias issuer returns 400. Excluded links have no
provider and cannot keep an account accessible. Fixed providers still use
UnlinkOIDC and omit issuer. Custom stores must implement TenantStore for
aliases. Evaluate FirstFactors.UsableIssuer across every stored issuer in
one snapshot and again under lock for unlink and passkey removal.

### Import Microsoft subjects

Stop traffic and workers. Run Migrate after the OIDC returns migration.
Upgrade every replica before resuming traffic. Check accounts_go_version
for the position of migration 20261228154000. Rolling it back moves
accounts_go.microsoft_identity_imports to the restricted schema listed above.
Restore with Migrate before resuming. Keep the original client registration.
Use trusted records only. For ambiguous ownership, missing provenance or
a changed client, require recovery or linking from an authenticated account.

Bind a fresh UUIDv7, active account UUID, original client ID, exact subject,
optional unverified email or NULL, original link time and import time.

```sql
INSERT INTO accounts_go.microsoft_identity_imports
    (id, account_id, client_id, subject, email, linked_at, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $7);
```

Implement MicrosoftImportStore for custom imports. Reserve the client and
subject against signup and linking. Lock the active account, recheck the
reservation and refuse any existing concrete owner. A pending import grants
no access or fallback. Only the latest challenge can complete. Recheck the
client, tenant policy and ownership before consuming it. Clear pending
references before deleting challenges. Commit the link, its optional email,
import removal and session together after all factors succeed. Compare the
returned UUID with the imported account. Check the concrete link and original
time in AccountSignInMethods and confirm the client and subject row is gone.

### Return to the app after provider sign-in

Reserve accounts_go.oidc_returns and ag_rb_accounts_go_20261228135800. Run
Migrate and upgrade every replica before enabling redirects. Stop traffic
before rollback. Check accounts_go_version for migration 20261228135800.
Rolling it back moves pending and completed results to the restricted
schema. Restore with Migrate before resuming traffic.

1. After WithOIDC, keep the service returned by
   `WithOIDCReturn("/app/resume")`. Use the same path on every replica.
   Include the app mount prefix. Keep the registered callback under
   `/auth` in the example above. Serve the landing page on the HTTPS
   origin passed to Handler. Use a clean absolute path with no query,
   fragment or escapes. Without this option the result route is disabled.
2. Add `"redirect": true` to the provider start for login, signup, linking,
   credential confirmation or deletion. Omit it for direct JSON. Keep
   attempt_id with the operation in this tab only. Navigate to
   authorization_url. A later start replaces the shared browser cookie,
   even for another provider. The callback and result leave it to expire.
3. Follow the callback's 303 with GET, including after Apple POST.
   The callback records the outcome without changing the account.
   From the landing page POST `{"attempt_id":"…"}` as JSON to
   `/auth/v1/oidc/results` with the exact app Origin and cookies.
   Keep the same session state as at start. For authenticated operations
   include the original session and copy the CSRF cookie to X-CSRF-Token.
   Redeem within one minute of verification and before five minutes
   from start. Both deadlines are exclusive.
4. Clear the tab context. A 200 returns the account and sets session
   cookies. A 204 confirms linking. For 202 check kind, challenge and
   expires_at. Continue login with CompleteLogin. For credential, match
   operation to the intended change. For credential and deletion, submit
   the proof with the separate action before the original deadline.
5. Handle 403 oidc_refused as cancellation, 502 oidc_failed as provider
   failure and 410 oidc_stale as an unavailable result. Restart after
   a lost redirect. If redemption loses its response, check the current
   session or linked identities first. Never replay a proof or result.

Keep protocol parameters on the registered callback. Never forward them
to the app page or browser storage. Exclude callback queries, bodies,
authorization URLs, cookies and responses from app and proxy logs and
telemetry. Rate limit starts, callbacks and redemption.

Custom stores need OIDCReturnStore only for redirects. Save the attempt
and binding together. Exclude redirects from TakeAttempt. Claim once
before exchange and finish once with a verified identity or failure.
Keep only digests of browser and session credentials. Match the ID,
browser, configuration and expiry when spending the result atomically
before account work. Recheck session ownership and operation. Limit
login challenges to the original deadline. Prune expired rows and remove
account data during cleanup.

## Invitations

Enable InvitationConfig.AcceptAddressed only if people should join every
group that invited them at first signup by email. Tell them before signup.
The supplied invitation comes first, then open invitations to the mailbox
in UUID order across scopes and delivery methods. Up to 100 succeed together
or the account, link and grants all roll back. Accept the rest explicitly.
Existing users still accept each invitation. With `invitation_only`, open
an invitation before requesting the email link.

Pause traffic and workers. Run Migrate and apply [the grants](serve.sql).
Reserve the three tables and the rollback schemas in rows 6 and 7 of
the rollback table. Upgrade every replica before restricting signup or sending
links. Older replicas can still create accounts or miss deletion cleanup.
Stop traffic and workers before rollback. Restore with Migrate and apply
grants before resuming.

### Configure the app

1. Keep the service copies from WithMail if you send mail, WithInvitations
   and then WithSignInPolicy. Use the same fixed HTTPS Destination on every
   replica. Serve a page there without third-party scripts or analytics.
2. In Authorize, check the admitted issuer and operation. Check the proposed
   labels, address and payload on create. Only approve public labels. List
   checks the issuer with a nil object and each stored invitation separately.
   List omits denied rows. Follow next_cursor even on an empty page until
   the cursor is empty. It tracks the last row examined.
   Revoke checks the stored object. Only the issuer manages an invitation
   without a scope. See [scopes](#let-a-scope-own-its-invitations).
3. In Apply, use the supplied pgx transaction for app SQL. Use Acceptance.ID
   as a unique grant ID. Treat Payload as untrusted JSON. Never commit, roll
   back, send mail or call external services from Apply. Return an error to
   roll back the grant, use count, acceptance and any new account, mailbox
   verification, credentials and session. A retry by the same account
   consumes no further use. Existing sign-ins grant nothing on their own.
4. Set SignupMode to `open` (default), `invitation_only` or `closed`.
   DisableSignup also closes signup. Closed blocks all new accounts.
   Existing admitted users can still accept. Check `signup_mode` and the
   enabled methods independently. The `signup` flag permits ordinary signup.
   Rate limit each invitation operation by client and purpose in Allow.
   Limit delivery separately by normalized address.

   During a transaction, the service calls Authorize for revocation,
   Admit for redemption and Allow for the confirmation address. These
   callbacks must never acquire another connection from the same pool.
   Log any Apply failure safely in the app. The service hides its cause.

For the [basic example](../examples/basic/main.go), create an account
first. Create this app table and grant the app access to it.

```sql
CREATE TABLE public.demo_grants (
    id uuid PRIMARY KEY,
    invitation_id uuid NOT NULL,
    account_id uuid NOT NULL,
    payload json NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX demo_grants_account ON public.demo_grants(account_id);
```

Set ACCOUNTS_INVITATION_MANAGER to that account UUID and set
ACCOUNTS_SIGNUP_MODE to `invitation_only`. For mail delivery, restart with
the [SMTP settings](#smtp-settings). Without them the example uses hand links.
Supply the app page at `https://localhost:8443/join` separately.

### Send and accept a link

1. Use the [HTTP contract](../api/openapi.yaml) under your mount point.
   Send the exact Origin on writes. Use the session cookie for management
   and acceptance. Include the CSRF cookie and header on authenticated writes.
   POST to `/v1/invitations`. Set delivery to `link` to copy the returned
   link once. Set it to `mail` with an address and locale `de` or `en`
   for trusted delivery. Only Send receives the mailed secret. Use
   Message.Link for the action. If you use Message.Subject and Message.Body,
   [limit user input](#smtp-settings) and render both fields as plain text.
   Keep messages, request bodies, fragments and adapter errors out of logs.
2. Read the fragment into memory and remove it from browser history
   immediately. POST the token to `/v1/invitations/preview`. Render
   inviter and purpose as text. Stop for invalid, expired, exhausted or
   revoked links. Show the current account and allow switching on mismatch.
   With a token, a stale session or denied admission gives the same preview
   as an anonymous request. Resuming without a token requires a live,
   admitted session. Preview and opening the page never spend a use.
3. A forwarded mailed link still proves the bound address. An unaddressed
   hand link verifies nothing. An addressed hand link needs a verified
   matching account, matching email sign-in, trusted provider proof
   at signup or independent proof. For
   the latter, POST the token to `/v1/invitations/confirmations`.
   Show the same message for every 202. Keep the invitation in the original
   tab and copy the proof from the second page's `confirmation` fragment.
   Only the latest proof works, for up to 15 minutes.
4. After a click, send `invited_signup` with `token` and any `confirmation`
   on password signup, provider login start or email sign-in request.
   Discard the invitation before navigating away. Complete the normal
   provider callback, result and any factor challenge. For an existing
   identity, POST `{}` to preview in the resulting session. After explicit
   approval POST `{}` to `/v1/invitations/accept` in that session.
   Finish before the original flow and invitation deadlines. Already
   signed-in users can submit the proofs directly to accept.
5. GET `/v1/invitations` with status `open` or `used`. A partially used
   open link appears in both lists. Pass next_cursor until empty.
   DELETE `/v1/invitations/{id}` to revoke.

Deletion revokes issued invitations without a scope immediately. Final
cleanup removes those invitations and their dependents. Scoped invitations
stay open. Cleanup clears their issuer and keeps the inviter label, the
acceptances and the use count. If the account verified its email
address, cleanup also removes invitations addressed to it and their
dependents.
Other acceptances lose the recipient UUID and keep the count. Keep personal
data out of labels and payloads. Erase app references in Cleanup and
define retention for your grants.

Custom stores need InvitationStore only when enabled. Supply the migrated
PostgreSQL schema, a read-committed pgx transaction and a Store bound to
it with the enabled authentication extensions. Keep the same account,
session and invitation lock order. Bind challenges to the resulting
session in the factor transaction. Clear replaced and expired flows.
See postgres_invitation.go and postgres.go for the storage contract.

### Let a scope own its invitations

An organization has two administrators. The first one invites a colleague
and leaves. The second one must see and revoke that link. Give the
invitation a scope for this, for example the ID of the organization.

1. Run Migrate and upgrade every replica before you create an invitation
   with a scope or from the server. Older replicas cannot read a row
   without an issuer and ignore the scope.
2. Make Authorize check Scope, then set InvitationConfig.Scoped to true.
   It is false by default, because a policy that ignores Scope would
   approve requests for every scope. While it is false, sessions get 403
   for any request with a scope.
3. POST `scope` with the invitation. Use 1 to 100 characters without
   control characters. Include at least one non-whitespace character.
   The scope never changes. The library compares it exactly.
   Authorize receives it with the proposed object.
4. GET `/v1/invitations?scope=team-7`. Authorize first receives an object
   that holds nothing but the scope, then each stored invitation. Items
   carry `scope`, `email` and `payload`, so return true only for people who
   may read them.
5. DELETE `/v1/invitations/{id}?scope=team-7`. Authorize checks the scope
   before any lookup, so a refusal does not tell whether the ID exists.
   IDs outside the scope get 204 and stay unchanged.

Without `scope`, list and revoke cover only the caller's own invitations
without a scope, and items omit `email` and `payload`. A person who loses
the right to a scope also loses the invitations they issued there.

### Manage invitations from the server

These Go methods need WithInvitations. They have no HTTP route and call
neither Authorize nor Allow. Call them only from trusted code such as an
operator command. They work with or without InvitationConfig.Scoped.

| Method | Effect |
| --- | --- |
| CreateServerInvitation | Creates an invitation without an issuer, by link or mail. Admit and Apply still run on acceptance. |
| ListServerInvitations | Lists the invitations of one scope, or with a nil scope all without one, from every issuer. Items carry `email` and `payload`. |
| RevokeServerInvitation | Revokes any invitation by ID and ignores missing or revoked IDs. |
| ImportInvitation | Stores an invitation from another system with its UUIDv7, times, use count and token digest. |

The library keeps no audit log. Record each created, revoked and imported
invitation in the audit log of your app, with the server as the actor.

ImportInvitation takes the SHA-256 digest of the token text as it appears in
the link. The token must be 32 random bytes in Base64url without padding,
which gives 43 characters. If your system stored a digest of the decoded
bytes, issue those invitations again. A known ID or digest returns
ErrConflict. A missing or deleted issuer returns ErrUnauthorized. Leave
IssuerID nil to import without an issuer.

## Sign in by email

You can use email as the only sign-in method. The app supplies delivery,
a bounded queue and admission policy.

1. Reserve accounts_go.email_sign_ins and ag_rb_accounts_go_20261228140000.
   Pause traffic and workers for Migrate. Apply the serving grants before
   resuming, even with links disabled. The accounts trigger needs access
   to email_sign_ins for signup, address changes and deletion.
   Keep links off while older replicas
   serve traffic. Stop traffic and workers before rollback. Migrate restores
   the saved table. Apply the same settings on every replica.
2. Keep the copies from WithMail, WithEmailSignIn and WithSignInPolicy in
   that order. Email sign-in defaults to off. DisablePasswordLogin lets you
   run without passwords. PasswordReset stays independent. DisableSignup
   restricts links to existing accounts with a confirmed current address.
   Import verification only with evidence of prior mailbox access.
3. Show the option when SignInMethods reports email_sign_in. Post the email
   to `/v1/email-sign-ins` under the app mount. Send JSON and the exact app
   Origin for both requests. Show “Check your inbox if this address is
   eligible” for every empty 202. In Allow, limit the source and normalized
   address separately across replicas. Limit redemption by source using
   the email_sign_in key.
4. Enqueue without waiting. Admit runs in the worker and again at redemption
   with the stored account or the same proposed UUID and address. Render
   EmailSignIn with the recipient and ExpiresAt. Use a fixed HTTPS app page
   and put the secret in the fragment. Clear the fragment immediately and
   hold the secret only in memory. Opening or previewing the page leaves
   the link usable. Keep tokens out of logs and analytics.
5. On a confirmation click, post the token to `/v1/email-sign-ins/confirm`.
   The newest link expires 15 minutes after the request. A 400 means you
   need a new link. A 202 sets no cookies. For next_step email_passkey follow the next
   section. Otherwise submit the challenge with a TOTP
   or recovery code to `/v1/sessions/complete` within five minutes. Admission
   runs again. Only 200 sets cookies. A new account has a verified address
   and no password. A completed return visit triggers a sign-in notice.

Email links grant no separate proof for credential changes or deletion. They
count as a full sign-in. An account that has no other credential can use it to
[request a deletion link](#delete-with-a-recent-sign-in).
For custom storage, implement EmailSignInStore. Lock the owner before the
proof. Order replacements by request time and UUIDv7. Keep the latest
marker through consumption and delivery failure. Prune expired rows on
issue. Save only digests and invalidate only the failed delivery. In one
transaction recheck the owner, verification, address availability and expiry,
spend the proof and create the account if needed. Commit with a fresh session
or a challenge bound to the verified mailbox and enrollment. Recheck both
and the enabled method at completion. Invalidate proofs on address changes
and deletion. See [the adapter example](../example_test.go) for both locales.

### Require a passkey after the link

1. Stop older writers before anyone can enroll. Run Migrate through
   20261231230200 and apply [serve.sql](serve.sql). Upgrade all replicas and
   workers before enabling the option. Call WithEmailPasskeyFactor on the
   copy with WithEmailSignIn and WithPasskeys. Keep TOTP configured where
   people use it. During rollback stop all traffic and workers. Step 1
   moves all four tables together. Restore with Migrate and check grants
   before resuming on compatible code.
2. Use AccountSignInMethodsWithEmailPasskeys or the account methods route.
   Check email_passkey_enabled even if email_passkey_ids is empty.
   Register a standalone key first if necessary. Registration alone selects
   nothing. Under `/v1/accounts/current/email-passkeys` POST credential_id
   to `/begin`, then POST the browser assertion to `/finish`. Keep the
   ceremony cookie. Settings require a confirmed address, browser session,
   CSRF proof and recent full sign-in. Sign in again if that interval ends.
3. Save passkey_codes offline on first activation. This ends other sessions,
   including mobile sessions. Select backups the same way without changing
   the codes. DELETE a credential ID under this route to deselect it.
   Keep one selected key when deselecting or removing a passkey. DELETE
   the collection to disable the policy and discard its codes. Changes
   invalidate outstanding links and email challenges.
4. For EmailPasskeyRequired or a 202 with next_step set to email_passkey,
   POST challenge to `/v1/email-sign-ins/passkeys/begin`. Send challenge
   and the browser assertion as credential to `/v1/email-sign-ins/passkeys/finish`.
   If totp_required, include either totp_code or an unused authenticator
   recovery_code. User verification never replaces that proof here.
   The same steps apply to invitations.
5. If all selected keys are lost, POST challenge and one passkey_code to
   `/v1/email-sign-ins/passkeys/recovery/begin`. This spends the code.
   POST challenge and the registration as credential to `/recovery/finish`
   under the same passkey route. Use the returned options and new cookie
   for the final assertion. Only FinishEmailPasskeyLogin grants a session.
   It publishes the replacement, selects only that key, rotates the codes
   and ends earlier sessions. Older standalone keys remain registered.
   Without a backup or code, email alone cannot restore access.
6. Keep the original five-minute deadline through all steps. Send secrets
   only in request bodies and protected cookies. Exclude them from logs.
   Custom stores must implement EmailPasskeyStore on the main store and
   inside invitation transactions. Serialize policy changes and login on
   the account. Reject legacy completion for enrolled accounts. Commit the
   assertion, required proofs, invitation transfer and session together.

## Account mail

For messages with one action, the app can call
[mailrender.Render](../mailrender/example_test.go) to get HTML and plain text
bodies. Supply the brand, a trusted white logo over HTTPS, the language and all localized
copy, including readable dates. Use a short link label for Fallback. Both
HTML links open the same address. Only plain text displays the full address.
Optional Facts pair labels with values in reading order before the button.
The header and button use the app color, darkened when white text would
have less than 4.5:1 contrast in light mode. The renderer checks
URL syntax without fetching assets. The app decides which destinations to
trust, when to send, which subject to use and how to deliver both parts.
On error both bodies are empty. Stop delivery for that message.

1. Run Migrate and reserve accounts_go.account_mail_tokens and
   ag_rb_accounts_go_20261227114539. Configure the same policy on every replica.
   Use NewWithMail or keep the copy returned by WithMail after NewWithTOTP.
   The [basic example](../examples/basic/main.go) sends mail once you set
   its [SMTP settings](#smtp-settings). Set ACCOUNTS_PASSWORD_RESET
   to true only if you allow mailbox recovery. Otherwise keep operator-only
   recovery. Authenticated password changes work independently.
2. Implement Send to render Message.Purpose for Message.Recipient.
   Build a link from a fixed HTTPS app origin. Put the token in a fragment
   on a page without third-party scripts. Remove it from browser history
   immediately. Require a deliberate user action before posting JSON to the
   [redemption route](../api/openapi.yaml). Never log messages, tokens or
   request bodies. Keep delivery diagnostics inside your adapter.
3. Submit must return immediately. Bound concurrency and use a separate
   timeout for each accepted job. Return false when full. Run admission
   using account data available to the worker. Limit requests by client
   and normalized address across replicas. Limit redemption by client and
   purpose and bound concurrent password hashing.
4. Sign up, then call RequestEmailConfirmation with the session and CSRF
   proof. Only the stored address receives a link. Call ConfirmEmail within
   24 hours. Neither password signup nor provider signup proves mailbox ownership.
   Confirmation also works for accounts without passwords.
5. Call RequestPasswordReset with the email. Every valid request returns
   202 even when disabled, limited or refused. Only admitted accounts with
   a confirmed address and an existing password qualify. Call ResetPassword
   within 30 minutes. Send token and newPassword. A successful reset ends
   every session and revokes all API keys. It keeps second factors and linked methods. Sign in again.
   Both redemptions return 204 without cookies. Invalid links return 400.

Only the newest link for each purpose works. A password change cancels
reset and deletion links. A failed send triggers deletion of that digest. Request a
new link after failure. Jobs are best effort and can be lost on shutdown.
After a completed login to an existing account, Send receives a NewSignIn
notice for a verified current address. Notice failure leaves the session
intact. Signup, linking and pending challenges send no notice.

Custom stores implement MailStore. Save only digests. Lock the active
account before rechecking credentials, verification and the initiating
session for confirmation requests. Recheck the address key, purpose,
digest and exclusive expiry at redemption. Refuse the purpose deletion
there. Confirming an address removes an older deletion link. Consume and
apply the change in one transaction. Clear verification and outstanding proofs if you
change an address outside the library.

### SMTP settings

The library passes no sender to Send. The adapter of the app sets it for
every purpose. The [adapter of the basic example](../examples/basic/smtp.go)
reads these variables once at start.

| Variable | Type | Default | Example |
| --- | --- | --- | --- |
| `ACCOUNTS_SMTP_HOST` | Host name without a port | None, mail is off | `smtp.example.com` |
| `ACCOUNTS_SMTP_PORT` | Number from 1 to 65535 | `587` | `465` |
| `ACCOUNTS_SMTP_USER` | Text | None, no login | `mailer` |
| `ACCOUNTS_SMTP_PASSWORD` | Text | None | `synthetic-password` |
| `ACCOUNTS_SMTP_PASSWORD_FILE` | Path of a file with the password | None | `/run/secrets/smtp` |
| `ACCOUNTS_SMTP_TLS` | `starttls` or `tls` | `starttls` | `tls` |
| `ACCOUNTS_SMTP_FROM` | One address, with or without a name | None, required with a host | `My App <no-reply@example.com>` |

- Without a host, the example ignores the other variables.
- Set the user together with a password. Set the password directly or as a
  file, but not both. The example trims white space around the text of the file.
- `tls` starts with TLS, usually on port 465. With `starttls`, the server must
  offer STARTTLS. The example never sends mail without TLS.

Use the prefix of your own app, for example
`MY_APP_SMTP_FROM="My App <no-reply@example.com>"`, and follow these rules
for the sender:

- Put quotes inside the value around a name with a comma:
  `"Acme, Inc." <no-reply@example.com>`.
- If the value has no name, use the name of the app. The example uses `Example`.
- Write the name only into the header `From` and encode it when it is not
  ASCII. Pass the plain address to the envelope.

If your app includes user input in email, limit what people can write.
The example avoids free text, so invitations omit the inviter’s name and
the purpose of the invitation.

The links in the mails lead to `/confirm-email`, `/reset-password`, `/sign-in`,
`/confirm-deletion` and `/join` on `https://localhost:8443`. The example has no
pages there.
If a delivery fails, the example writes the purpose and the failed stage to
standard error.

## API keys

1. Reserve accounts_go.api_keys and ag_rb_accounts_go_20261227135804. Run Migrate
   before serving requests. Upgrade every replica before allowing issuance.
   Older recovery code cannot revoke keys. Rollback moves the populated
   table into the restricted schema. Keep traffic stopped until Migrate
   restores it and all replicas enforce revocation.
2. Keep the service returned by WithAPIKeys. Choose a stable, nonempty
   prefix of letters, digits or `-._~` in ASCII. Set Limit to zero for no
   cap. Create receives the admitted account, requested scope and optional
   UTC expiry. Accept only scopes and lifetimes the account may grant.
3. Manage keys through /v1/accounts/current/api-keys with the session
   cookie. POST and DELETE also require Origin and the CSRF cookie and
   header. Copy the secret from the 201 response into private storage
   once. Keep it out of logs, URLs and telemetry. Replace lost keys.
   ListAPIKeys returns up to 64 keys per page. Expired keys remain visible
   and count toward the limit until revoked. Expiry is exclusive and uses
   microsecond precision.
4. Extract the bearer over TLS. Call VerifyAPIKey with the channel and
   permission fixed by the protected route. Use receives safe metadata
   after admission. Check the exact scope, channel and permission on each
   request. Audit refusals by account and key UUID in the app. Rate limit
   requests and check access to the requested resource separately. A key
   principal cannot manage accounts or keys.
5. For imports, preserve account and key UUIDs, names, scopes, timestamps
   and null expiry. Copy the 32-byte SHA-256 digest of the complete bearer,
   including the prefix and unpadded base64url encoding of 32 random bytes.
   Use the same prefix and scope rules. Never import plaintext.

For an operator reset, lock the account before changing the password or
revoking sessions. Call `storage.RevokeAccountAPIKeys(ctx, tx, id, now)` with the same pgx transaction
and roll back on error. Issuing a key updates the account row. If PostgreSQL
reports a serialization failure (SQLSTATE 40001), retry the entire transaction
with a fresh snapshot. Email recovery always includes key revocation,
even without WithAPIKeys. A signed-in password change preserves keys.

Custom stores implement APIKeyStore. Serialize management on the active
account, including accounts without passwords. Lock the session next and
recheck expiry and revocation. Check the limit before inserting. Return
unrevoked metadata in ascending UUID order after the cursor. Use the
requested page size including the extra row for pagination. Recheck the
digest, account, scope, revocation and expiry before updating last use.

## Account deletion

Trusted server commands can call DeleteAccountAsOperator with the UUID.
Enable WithDeletion and use a store with OperatorDeletionStore. Confirm
with the operator unless they specify `--yes` and record their name in
the audit log. This skips Admit and the email link. The same Check can
refuse. Acceptance disables access immediately. Repeat calls succeed.
RunPendingDeletions performs the same cleanup and sends the closing notice.

A user with two sessions and an API key asks to delete the account from one
session. If mail is on and the address is confirmed, the user gets a link.
Both sessions and the key keep working until the user confirms. After that
all of them fail. A request that already passed authorization can finish.
Recheck access in sensitive writes and coordinate app cleanup with in-flight work.

1. Run Migrate before enabling deletion on any replica. Reserve
   accounts_go.account_deletions, accounts_go.deletion_challenges and
   ag_rb_accounts_go_20261227173200. Keep the copy returned by
   WithDeletion. The routes stay disabled by default. Supply a
   DeletionStore and a non-nil DeletionConfig.Cleanup. NewPostgres
   implements the store. You can call WithMail before or after WithDeletion.
   Keep factor and mail settings consistent across replicas.
2. Use the original session and CSRF proof throughout. Browser requests
   use POST under `/v1/accounts/current/deletion` with the exact Origin,
   both cookies and X-CSRF-Token. The existing provider callback uses its
   own browser proof. A key, sign-in challenge or app assertion cannot
   authorize deletion.
3. Choose one first factor. An account that has none follows
   [Delete with a recent sign-in](#delete-with-a-recent-sign-in). For a password, set DeletionProof.Password
   or send `current_password`. For a passkey, call BeginDeletionPasskey
   and FinishDeletionPasskey. In a browser, POST to `/passkeys/begin`
   under the deletion path. Pass publicKey to navigator.credentials.get
   and POST the assertion JSON to `/passkeys/finish`. Keep the ceremony
   cookie. The 202 response contains a challenge.
4. For a linked provider, use StartDeletionOIDC or POST the provider ID
   as JSON to `/oidc/start` under the deletion path. Navigate to the
   authorization URL. CompleteOIDC returns a *DeletionChallenge error
   on successful verification. In direct mode the callback returns
   202 with the challenge. In redirect mode the callback returns 303
   and the result POST returns 202 with the challenge.
   The issuer and subject must match. The signed auth_time
   must fall between the start of the flow and verification. Providers
   that cannot establish freshness cannot authorize deletion.
5. Call DeleteAccount or POST JSON to the deletion path itself. For a
   passkey or provider, set DeletionProof.Challenge or send `challenge`
   before expires_at, within five minutes of starting. Neither flow
   creates a session or deletes an account on its own. For enrolled
   accounts, include DeletionProof.Factor or send `totp_code` or
   `recovery_code`. Only a passkey with user verification at registration
   and assertion can skip this step. The usual attempt limits apply.
6. Read the outcome. DeletionAccepted, or 202 with the status `accepted`,
   is durable. The transaction disabled the account, invalidated its
   outstanding proofs, revoked sessions and keys and queued cleanup by UUID.
   The browser clears both cookies. End the browser flow here without polling.
   A lost response leaves the request queued. DeletionPending, or the status
   `confirmation_pending`, means that a link is queued and nothing is disabled.

### Confirm by email

The link applies when WithMail is on and the stored address was confirmed
through this library. An Apple relay address counts once it is confirmed.
The claim of a provider alone does not count, so an account that only uses a
provider takes the immediate path until its address is confirmed. That path
always needs explicit proof from steps 3 to 5 above.

1. GET the deletion path or call AccountDeletion before you show the form.
   If `email_confirmation_required` is false, say on the page that the
   account is disabled as soon as the person submits. An account without a
   confirmation method cannot be deleted in that state. Ask the person to
   confirm the address first. If `pending` is true, offer to withdraw.
2. Render Message.Purpose DeletionConfirmation in Send. Build the link from a
   fixed HTTPS app origin and put the token in a fragment, as for
   [account mail](#account-mail). Never log the token.
3. On the linked page, remove the fragment from the history. POST the token
   as JSON to `/v1/account-deletions/preview`. The answer has the email and
   the expiry and spends nothing, so a mail scanner does no harm. Name the
   account and the data that will be erased.
4. POST the token to `/v1/account-deletions/confirm` only after an explicit
   click, never on page load. The call needs no session and works on another
   device. It disables the account behind the link and leaves the cookies of
   the browser alone.
5. To withdraw, send DELETE to the deletion path with the session, Origin and
   CSRF proof, or call WithdrawAccountDeletion. It needs no fresh proof and
   returns 204 also without a link.

A link lasts 30 minutes and works once. A new accepted request
replaces it. A password change or reset, a changed address and a new
confirmation of the address end it. Logout does not. If your app changes the
address outside the library, clear email_verified_at and delete the rows of
the account in account_mail_tokens in the same transaction. Wrong, expired
and spent links all return 400.

A full mail queue returns 429, and a failed send removes the link. The
account stays usable in both cases and is never deleted without the link.
Preview and confirmation charge `deletion` in Config.Allow. Limit it by client.

### Delete with a recent sign-in

A person who signs in only by email link or through an identity provider of
their organization may have nothing to prove again. They can request the
emailed link with the sign-in of the current session. Only the link can then
disable the account.

1. Offer this if the account has no password, no usable passkey and no linked
   provider that is set up for sign-in here. A stored password counts even if
   DisablePasswordLogin is on. A passkey does not count while WithPasskeys is off.
   An identity from SignInVerifiedIdentity does not count unless WithOIDC
   accepts its issuer.
2. Call DeleteAccount with `DeletionProof{}` or POST `{}` to the deletion path.
   You can add `expected_email_confirmation_required`, but no other field. Keep
   the session, Origin and CSRF proof. The answer is DeletionPending, or 202
   with `confirmation_pending`. Both cookies and all sessions stay valid.
3. On ErrFreshAuthenticationRequired, or 403 with the code
   `fresh_authentication_required`, ask the person to sign in again and repeat
   the request. The full sign-in of this session, with every required factor,
   must be at most Config.FreshAuthMaxAge old. The default is ten minutes. A
   change to the authenticator also ends this interval.

| Answer | Reason |
| --- | --- |
| 400 `invalid` | The account has another credential, mail is off, the address is unconfirmed or the store lacks support. |
| 401 `unauthorized` | The session has ended. |
| 403 `fresh_authentication_required` | The sign-in is too old or its record is missing. |
| 409 `conflict` | The expected email confirmation differs from the actual one. |
| 409 `deletion_refused` | DeletionConfig.Check refused. |
| 429 `limited` | Config.Allow refused the address key or the mail queue is full. |

None of these answers disables the account or changes an existing link, except
that a full mail queue also drops the link it would have replaced.

NewPostgres supports this. Upgrade every replica before clients send `{}`.
Older handlers answer 400. A custom store opts in with RecentDeletionStore
once its RequestDeletion handles DeletionIntent.MaxAge. Without it the service
answers ErrInvalid. Check under the account and session locks, in the order
listed in [store.go](../store.go), and repeat the session and sign-in checks
after DeletionConfig.Check. Build DeletionIntent with keyed fields. Password,
Challenge and MaxAge exclude each other. A nil Challenge no longer stands for a
password, so read the Password field and refuse an intent without any proof.

A wrapper around the store does not opt in by embedding DeletionStore. Add
SupportsRecentDeletion only after it forwards the whole intent. If your app
accepts sign-ins from further issuers that can also confirm a deletion, add
them to DeletionIntent.FirstFactors first. Otherwise those accounts skip their proof.

### Check the deletion path before submitting

If GET returns `"email_confirmation_required": false`, include
`"expected_email_confirmation_required": false` alongside the explicit proof in POST.
Copy `true` the same way. If you omit the field, the server uses its mail
settings and the current verification state of the address.

If the requirement changes in either direction, POST returns 409 with the
code `conflict`. The account and any existing link stay unchanged. Fetch the
status again. Show whether the account will be disabled immediately or after
email confirmation. Ask for consent again before you resubmit.

Upgrade every serving replica and custom store before clients send the field.
Older handlers reject unknown fields with 400. In RequestDeletion, compare
a non-nil ExpectedEmailConfirmationRequired with the actual requirement
under the account lock after proof and policy checks. A link is required
when Link is non-nil and the address is verified. On mismatch, roll back
the transaction and return ErrConflict.

### Refuse a deletion

DeletionConfig.Check can return a DeletionRefusal such as `last_owner`. The
API answers 409 with the code `deletion_refused` and your code in `reason`.
Map that code to your own text. Use lowercase ASCII letters, digits and
underscores, at most 64, starting with a letter. Any other error returns 500
without its text.

Check runs after the proof when the person asks, and again when the person
confirms. Each time it runs in the transaction that locks the account, and an
error rolls everything back. After a refused confirmation the link still works
until it expires. Use only the given transaction. Never commit it, send
anything or take another connection from the same pool.

To keep the last owner of an organization, lock the row of the organization
first. Then count the other owners whose account is not disabled:

```sql
SELECT id FROM orgs WHERE id = $1 FOR UPDATE;
SELECT count(*) FROM org_owners o JOIN accounts_go.accounts a ON a.id = o.account_id
WHERE o.org_id = $1 AND a.id <> $2 AND a.deleted_at IS NULL;
```

The membership of a disabled account exists until Cleanup, so a count without
deleted_at is wrong. Every other change of ownership must lock the same row.
PostgreSQL can end a deadlock with an error if such a change locks the
organization before an account. The deletion then returns 500 and can be retried.

### Clean up

Run RunPendingDeletions from trusted app code at startup and periodically.
Each pass reads pages of 64 in request time and UUID order. Cleanup receives
the caller's context, old UUID and original UTC request time outside the
transaction. Return false to defer. Errors leave the row pending and the
pass reports them after other rows progress. Cancellation stops the pass.
Concurrent workers and crashes after hook success can repeat delivery.
Make cleanup idempotent by UUID. The app controls deadlines, retention,
audit and revocation at other providers. Remove dependent app references before
returning true with no error. See [Apple revocation](#apple-revocation).

Completion atomically removes the account and its credentials. Until then,
the email, passkeys and provider links remain reserved. Only the old UUID
and request and completion times remain. New signup gets a new UUID.
An earlier deleted_at flag alone never queues work. To roll back, stop
traffic and workers first. Rollback moves deletion state and in-progress
deletion ceremonies into the restricted schema. Run Migrate to restore
them before resuming traffic and cleanup.

With mail on, a confirmed address gets one message with the purpose
DeletionCompleted and no token. It is queued after the transaction that erased
the account. A lost or failed message is not repeated, because the address is
gone by then.

Custom stores implement RequestDeletion, DeletionState, WithdrawDeletion,
DeletionCandidate and ConfirmDeletion, and return the address from
CompleteDeletion. The contract is in [store.go](../store.go).

### Upgrade to confirmation by email

An app that already uses WithMail and WithDeletion gets the link with this
version. Older replicas disable the account without a link.

1. Add both mail purposes to your templates and publish the linked page.
2. Read the outcome of DeleteAccount or the `status` of the 202 response.
   Treat only `accepted` as a disabled account.
3. Stop deletion traffic. Run Migrate, which allows the purpose deletion in
   account_mail_tokens, and reserve ag_rb_accounts_go_20261229002500.
4. Upgrade every replica and worker, then allow deletion traffic again.

To go back, stop traffic and workers and call Rollback through step 7. That step moves
live deletion links into the restricted schema, and the next Migrate makes
them valid again with their old expiry. Keep traffic stopped from Rollback
until Migrate. The old version cannot remove a link that is set aside, so the
link would survive a password change or reset made in between. If you run the
old version with traffic anyway, wait 30 minutes after Rollback before you call
Migrate, or first delete the rows in
ag_rb_accounts_go_20261229002500.account_mail_tokens. Migrate drops links of
accounts erased in the meantime. It fails without changes if a link collides
with a live row.

## Apple revocation

After an accepted deletion, RunPendingDeletions can revoke access at Apple.
The option is off by default. Even then the worker checks for stored tokens.

1. Stop traffic and workers. Reserve accounts_go.apple_refresh_tokens and
   ag_rb_accounts_go_20261229015000. Run Migrate, apply the
   [serving grants](serve.sql) and upgrade every replica and worker.
2. Keep a separate 32-byte key outside PostgreSQL. Set CurrentVersion to
   its name, for example `v2`. Supply a concurrency-safe Key function that
   returns the bytes for each version and nil for an unknown version.
3. After WithOIDC, keep the service returned by WithAppleRevocation on
   every replica and worker. Use the same Apple provider, client ID and
   keys everywhere. Supply a client secret valid at the time of revocation.
   Rebuild the services after each rotation, then resume traffic and cleanup.
4. Distribute new keys before changing CurrentVersion. Keep old versions
   while any token, redirect result or backup uses them. Stop traffic and
   workers throughout rollback and restore.

A successful Apple exchange encrypts the refresh token with AES-256-GCM.
A redirect keeps it encrypted until the browser collects the result.
Sign-in, linking and fresh proof save it with the identity transaction,
even when a second factor is pending. A new token replaces the previous
one for the same client and subject. A missing token or an unlink leaves
it in place. Custom stores implement [AppleTokenStore](../store.go).

| Result | Worker action |
| --- | --- |
| No token | Proceed with deletion. |
| HTTP 200 | Erase that token. Repeating the request after a crash is safe. |
| Connection failure, 10-second timeout, HTTP 429 or 5xx | Report failure and skip Apple for the rest of this pass. |
| Any other HTTP status | Report failure without following redirects. |
| Missing configuration, provider or key, wrong client ID, unreadable token or expired secret | Report failure without contacting Apple. |
| Caller cancels | Stop the pass. |

App cleanup runs even after failure. Retry on each pass. Once cleanup
succeeds, the worker can erase the account when all tokens are gone.
From seven days after acceptance it also erases remaining tokens with
the account. Check errors.Is for ErrAppleRevocationAbandoned and alert
the operator with the account UUID. Revocation can no longer be retried.
Check credentials and keys on earlier failures.

Accounts from before setup and identities added by AttachOIDCIdentity
have no token until a later Apple sign-in supplies one. Deletion proceeds.
For these accounts and abandoned revocations, tell the person how to
remove the app in their Apple account settings.

## Enable profiles

1. Reserve accounts_go.account_profiles and ag_rb_accounts_go_20261228134532.
   Reserve ag_rb_accounts_go_20261229174612 for the new fields.
   Run Migrate before deploying new writers. Existing profiles keep their data.
   Stop traffic and cleanup workers throughout rollback and restore.
2. Keep the service returned by WithProfiles. Pass a policy that checks the
   viewer against the target UUID on every picture request. The
   [example](../examples/basic/main.go) allows only the owner.
   Built-in redirect login skips the profile scope and leaves the name unset.
   Direct OIDC login requests the profile scope when discovery lists it,
   except for Apple. This can prompt for consent. Only a new account takes
   a valid name from the verified ID token. Later logins and links leave
   the name alone. The library never fetches provider pictures.
3. Read `/v1/accounts/current/profile` under your mount point with the session
   cookie. Render Profile.Label as text. It uses display_name, then the
   available first_name and last_name joined with a space, then full email.
4. Send `{"display_name":"Ada"}` as JSON by PUT to the same URL.
   Send `{"display_name":null,"first_name":"Ada","last_name":"Lovelace"}`
   to clear the display name and set both structured names. Supply at least
   one field. Omission preserves a value. Duplicate and unknown keys fail
   the whole update. For each write send the trusted
   Origin, both cookies and the CSRF cookie value in `X-CSRF-Token`.
5. PUT raw image bytes to the profile URL plus `/picture` with the matching
   media type from the [contract](../api/openapi.yaml). DELETE there to clear
   it. Each write returns the profile. For a null picture_version, draw
   initials locally. Otherwise load
   `/v1/accounts/{account_id}/pictures/{picture_version}` under the same
   mount. The JPEG contains only the centered crop on white. Revalidate
   with If-None-Match. Replacement and removal retire the old URL.
   Limit concurrent picture uploads in the app. Decoding one image can
   use more than 100 MiB of memory.
6. Authorize the app's export before calling ExportProfile with the UUID.
   Include FirstName, LastName, DisplayName and JPEG from that single read. Disabled accounts
   disappear from reads immediately. Final cleanup deletes the profile.

Implement ProfileStore for custom storage. SetDisplayName and display-only
requests still call SaveDisplayName. For structured edits implement
ProfileUpdateStore.SaveProfile. UpdateProfile uses a Set flag per field.
A set flag with a nil pointer clears the value. Missing support returns
ErrInvalid. Lock the active account and then
the session. Check owner, absolute and idle expiry and revocation under lock. Update only the
requested fields and return the resulting profile in the same transaction.
Match the active target and current version before returning any bytes.
With OIDC, implement ProfileIdentityStore to commit a new account, optional
name, identity and session together.

For imports, leave absent names unset. Run ValidateDisplayName before
inserting a supplied name. It rejects controls before trimming and accepts
1 to 100 Unicode code points after trimming. Inside the account transaction,
bind a new UUIDv7, the account UUID, three nullable names and the import time
to this statement. Abort the transaction on error.

```sql
INSERT INTO accounts_go.account_profiles
    (id, account_id, display_name, first_name, last_name, created_at, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $6);
```

### Provision a profile from a trusted adapter

1. Verify the provider, token, browser binding and address. Set EmailVerified
   explicitly. FinishReturn stores ProfileSeed only for a ready login with
   verified email. Keep these claims out of logs and client responses.
   Each invalid optional field is dropped separately.
2. Use FindReturn while live. Check browser, state and provider configuration.
   Commit TakeReturn before account work, including any callback. A failure
   requires a fresh login. Expired and spent results cannot be redeemed.
3. Check identity ownership, signup policy and admission independently of
   profile claims. For an existing identity, use normal login. Never seed on
   linking, proof or a race fallback.
4. Approve a non-secret picture source independently before fetching any
   bytes. Restrict redirects and destinations, time and size in the adapter.
   Pass optional image media type and reader to PrepareProfileSeed before
   taking locks. It normalizes the picture like an upload and creates a
   private UUIDv7 version. Missing or invalid images leave it unset. GivenName
   and FamilyName fill the structured fields. Name stays unsplit.
5. For a new account call SeedIdentityStore.CreateIdentityWithSeed with the
   prepared profile. Its optional callback receives context, pgx.Tx and the
   new Account. Use that transaction for database work only. Hook or uniqueness
   failure rolls back account, identity, profile, full sign-in and session.
   After a race recheck ownership and admission before any normal login.

Configure WithProviderAccountURLs with exact issuer keys and static account
destinations. It copies the map. ProviderAccountURL works without discovery.
Only the concrete linked issuer supplies account_url, including for Microsoft
tenants. An absent mapping omits the field. Picture references and account
destinations require HTTPS and a host, at most 2048 bytes, without credentials,
query or fragment. URL validation alone cannot establish trust.

### Upgrade Go callers

Use keyed literals for Profile, ProfileExport, OIDCReturn and generated
profile and linked identity types. Their new fields change positional
literals. Regenerate HTTP bindings and implement ListSessions, LogoutAll and LogoutOthers
on generated servers. Existing store interfaces and display-only requests
remain supported. No new provider scope is required.

## Mobile sessions

An installed app lets the person enter or change the HTTPS server at sign-in.
Bind the entire attempt to that server, including its mount prefix. Require a
trusted certificate and refuse redirects on credential requests.

1. Reserve mobile_authorizations and mobile_tokens in the selected schema.
   Stop traffic and workers, run Migrate through 20261231230200 and apply
   [serve.sql](serve.sql). Upgrade all replicas before enabling the routes.
   Existing browser sessions remain usable. For rollback, stop traffic and
   workers through the next Migrate. Step 4 moves both tables with their
   indexes and foreign keys to the private schema in the rollback table.
   Check its ownership and grants. Recheck serving grants after restore.
2. Keep the copy from `s.WithMobileClients(map[string][]string{"my-wishes": {callback}})`.
   Use `https://app.my-wishes.de/mobile/callback` for official hosting and
   `my-wishes://auth/callback` for self-hosting. Register only the callback
   that belongs to the deployment. The library has no defaults. Use lowercase
   hosts, a clean absolute path and a private scheme with a dot or hyphen.
   Omit user information, wildcards, query and fragment. Both comparisons
   use the exact registered string. The [example](../examples/basic/main.go)
   reads the string ACCOUNTS_MOBILE_CALLBACK. Empty disables the feature.
3. Generate independent random state and verifier values with 32 bytes each.
   Encode them as unpadded base64url. Hash the ASCII verifier with SHA-256
   and encode the digest the same way. Open the system browser at the app's
   sign-in page with response_type=code, client_id, redirect_uri, state,
   code_challenge_method=S256 and code_challenge. Keep the verifier on
   the device. Public clients have no secret.
4. Reject duplicate parameters and call ValidateMobileAuthorization before
   starting login. Keep the request in the initiating page and clear the URL.
   Use no-store and no-referrer. Exclude query strings, cookies, authorization
   headers and bodies from logs. Keep provider state and PKCE separate.
   Finish password, passkey, email or provider login and all required factors.
   For an OIDC return, collect the provider result in the login tab. If mail
   opens another tab, return to the initiating page and check the session
   there. A 202 challenge still needs completion. Cancel by discarding the
   request. Never navigate to a callback on failure.
5. Show the client, server and account. Capture the CSRF proof before reading
   the account and check it again after reading. Only on explicit approval,
   POST the same fields with both cookies, trusted Origin and that proof to
   the authorization endpoint in the [contract](../api/openapi.yaml).
   Navigate to the returned callback_url. The app checks the callback and
   original state once and exchanges the code within two minutes using the
   same client, redirect and verifier on the chosen server. Browser logout
   invalidates pending codes. Exchange creates an independent session without
   extending fresh authentication.
6. Store the pair in the device keychain. Send the access token as Bearer.
   Native calls omit cookies, Origin and CSRF. Access lasts up to ten minutes.
   Serialize refreshes and atomically replace both values. Refresh retires
   previous access. Reusing an old refresh revokes the family, even after
   a lost response. Sign in again if that happens. Idle expiry applies.
   The UTC family deadline stays fixed at the earlier of 30 days and
   Config.Lifetime from exchange. Revoke with the current refresh token
   on mobile logout, then erase the local pair. Password change, reset and
   accepted deletion end all sessions.

Only current account, account sign-in methods and enabled profile and picture
operations accept mobile access. Picture visibility still applies. Use the
browser for credentials, API keys and deletion. Rate-limit the `mobile`
attempt key per caller. Mobile admission can use the same pool. Release the
lookup connection before calling Admit once. Skip revoke and known refresh
replay. Recheck state and registration under lock and handle replay before
applying the saved decision. Custom stores implement MobileStore.
For approval only, check the browser session's unexpired full sign-in proof
under lock against Config.FreshAuthMaxAge (ten minutes by default). Update
custom stores and positional MobileRequest literals. On HTTP 403
`fresh_authentication_required`, complete browser sign-in again and repeat
approval. Exchange and refresh do not require renewed proof.
Keep only digests, including spent refresh digests through family expiry.
Before deploying writers, grant DELETE on mobile_tokens as in serve.sql.
In the issuing transaction, prune expired codes before saving a code and
expired families before saving a pair, including rotation. Use the locked
issue time and include equal deadlines. Access expiry alone keeps the row.

For bearer profile writes, also implement MobileProfileStore. Without it,
the service rejects these writes with 401. Return a separate ProfileWriter
for each request. Keep the access digest and idle timeout with that writer.
For structured names, the writer must also implement ProfileUpdateStore.
After locking the account and session, lock the matching token generation
in that session. Read the clock under lock. Reject a missing, rotated or
expired token, an expired or revoked session and a reached idle limit with
ErrUnauthorized. A zero idle timeout disables the idle check. Keep the locks
until the profile transaction ends.

In Wishlist, use the first release containing these methods. Embed
`accounts.MobileStore` in the interface forwarded by ownerStore.
Forward `accounts.MobileProfileStore` too for profile writes.
In OwnerSessions.Authenticate call `service.AuthenticateMobile(r)` for a
bearer and use the admitted account and session UUID. Reject failures
without cookie fallback. Keep API keys restricted to MCP. Limit the outer
Origin exception to enabled, cookie-free native token POSTs and the explicit
bearer routes, including authorized product handlers. Check object permissions
in the product.
