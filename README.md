# accounts-go

Add password signup, passkeys, OpenID Connect, optional TOTP and browser sessions to a Go app with PostgreSQL.
The app supplies its own admission policy and rate limiter. Compatibility
starts at 1.0.0. See the [concept](CONCEPT.md), [design](docs/design.md)
and [HTTP contract](api/openapi.yaml).

## Try it locally

Use Go 1.27.5, OpenSSL and an empty disposable PostgreSQL database.
Set the standard pgx connection variables such as PGHOST, PGUSER and
PGDATABASE. The role must be able to create schemas. From the
checkout, run the following in a shell.

```sh
export PGDATABASE=accounts_demo
createdb "$PGDATABASE"
demo=$(mktemp -d)
export ACCOUNTS_CERT="$demo/cert.pem" ACCOUNTS_KEY="$demo/key.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost \
  -keyout "$ACCOUNTS_KEY" -out "$ACCOUNTS_CERT"
openssl rand -base64 32 > "$demo/totp"
export ACCOUNTS_TOTP_KEY_FILE="$demo/totp"
go run ./examples/basic &
```

Wait for the server to start. The example listens on loopback, admits
everyone and shares a limit of 20 attempts per minute. Use only
synthetic data. Keep the cookie jar private and remove it after testing.

```sh
origin=https://localhost:8443
jar="$demo/cookies"
touch "$jar"
request() {
  curl -sS --cacert "$ACCOUNTS_CERT" -b "$jar" -c "$jar" \
    -H "Origin: $origin" -H 'Content-Type: application/json' \
    -w '\n%{http_code}\n' "$@"
}
proof() {
  awk '$6=="__Host-csrf" {print $7}' "$jar"
}
credentials='{"email":"reader@example.org","password":"synthetic example"}'
request -d "$credentials" "$origin/v1/accounts"
current="$origin/v1/sessions/current"
request "$current"
request -X DELETE "$current"
cp "$jar" "$demo/old"
request -X DELETE -H "X-CSRF-Token: $(proof)" "$current"
jar="$demo/old"
request "$current"
request -d "$credentials" "$origin/v1/sessions"
request -H "X-CSRF-Token: $(proof)" \
  -d '{"current_password":"synthetic example","new_password":"different example"}' \
  "$origin/v1/accounts/current/password"
request -d "$credentials" "$origin/v1/sessions"
request -d '{"email":"reader@example.org","password":"different example"}' \
  "$origin/v1/sessions"
```

Signup returns 201 with an ID and email. The read returns 200 with the same
account. Logout without proof returns 403. With proof it returns 204 and
clears both cookies. Replay returns 401. Login returns 200. Password change
returns 204 and ends all sessions. The old password returns 401 and the new
one returns 200. Stop the example and remove the temporary directory.

Session and CSRF cookies use SameSite=Lax so the browser sends them on
the first top-level GET from an external link. Max-Age and Expires reflect
the fixed session lifetime. An optional idle limit can end a session sooner. Signing in again issues a fresh pair. Logout
clears both. Check Origin and session-bound CSRF proofs on app writes.

Only the OIDC callback can change state on GET. It requires a matching
state and browser proof. Apple uses an Origin-checked form POST with a
SameSite=None proof. The callback clears the proof after consuming the
attempt. A passkey finish spends its Strict cookie once Origin passes,
even if verification fails.

## 🔐 Add an authenticator

The example reads a base64 string with 32 random bytes from
`ACCOUNTS_TOTP_KEY_FILE` or `ACCOUNTS_TOTP_KEY`. Set only one. If both are
absent, the example uses `New` and refuses login for enrolled accounts. Keep
the key for as long as you keep the database.

Use [NewWithTOTP and versioned keys](docs/design.md#authenticator-setup)
in your app. A 202 login response requires another step. Only a 200 response
starts a session. Follow the [HTTP contract](api/openapi.yaml) for request
bodies and [German setup guide](docs/de/design.md) for German instructions.

The example enables [passkeys](docs/design.md#passkeys) on localhost.
Use a browser that trusts your HTTPS certificate. Register a passkey while
signed in. After logout, sign in without entering an email address.

## ✉️ Account mail

Use `accounts.NewWithMail` or call `WithMail` on your TOTP service.
Supply delivery and bounded background work as in the
[basic example](examples/basic/main.go). Signup leaves email unverified.
The example sends mail through [its SMTP adapter](examples/basic/smtp.go) when
you set `ACCOUNTS_SMTP_HOST` and `ACCOUNTS_SMTP_FROM`. Write the sender as
`Name <address>`, for example `My App <no-reply@example.com>`. See the
[SMTP settings](docs/design.md#smtp-settings) for port, login and TLS.
The example has no pages behind the links in its mails.
Keep recovery under operator control by leaving `PasswordReset` false.
[Confirmation and recovery](docs/design.md#account-mail) describes the
link lifetimes, sign-in notices and session revocation.

## 🔑 API keys

Call `WithAPIKeys` before mounting the handler. Choose a prefix and supply
creation and use policies. The [basic example](examples/basic/main.go)
allows report reads over one channel. Show the secret once. Pass the
bearer and the route's required permission and channel to `VerifyAPIKey`.
Email recovery revokes all keys even when key creation is disabled.
See [API keys](docs/design.md#api-keys) for import and operator resets.

## 🗑️ Delete the current account

Keep the service returned by `WithDeletion`. Supply an idempotent
`DeletionConfig.Cleanup` and run `RunPendingDeletions` at startup and
periodically. `DeletionConfig.Check` can refuse, for example for the last
owner of an organization. The basic example has no app records and runs a pass every
minute. After the last login above, try this before stopping the server.

```sh
request -H "X-CSRF-Token: $(proof)" \
  -d '{"current_password":"different example"}' \
  "$origin/v1/accounts/current/deletion"
request "$current"
```

Without `ACCOUNTS_SMTP_HOST`, the 202 has the status `accepted`. It clears
both cookies and ends all sessions and API key access. The read returns 401.
With mail and a confirmed address, the status is `confirmation_pending` and
the account works until the person confirms through the emailed link. People
without a password, usable passkey or usable linked provider can request that
link with `{}` after a recent sign-in. Once cleanup finishes, signup with the same address
returns a new UUID. See [account deletion](docs/design.md#account-deletion)
for the link, refusals, required factors, provider callbacks and retries.

## 📱 Mobile sign-in

Keep the service returned by `WithMobileClients` after migrating and
applying the [serving grants](docs/serve.sql). To try the example, set
`ACCOUNTS_MOBILE_CALLBACK=my-wishes://auth/callback` before starting it.
Leaving it unset disables mobile sign-in. The system browser opens
`/mobile/sign-in` on the chosen HTTPS server. After confirmation,
exchange the code with S256 PKCE and keep the rotating pair in secure
device storage. See [mobile sessions](docs/design.md#mobile-sessions)
for the browser flow, permissions and replay handling.

## Integrate

Import `github.com/ostendorf-cloud/accounts-go`. Follow the
[example](examples/basic/main.go) to construct the service. Use
`storage := accounts.PostgresConfig{}` for a new installation. Run
`storage.Migrate(ctx, migrationPool)` once per deployment, then call
`store, err := storage.NewPostgres(pool)` with the serving pool.
The default schema is `accounts_go`. An app can keep its own `public.accounts`.
Set `Schema: "members"` for a custom installation.

The package functions still use `public`. Keep using them or select
`Schema: "public"` until you move existing data. Stop traffic before
`storage.Rollback(ctx, migrationPool)` and restore with Migrate before
resuming. See [PostgreSQL storage](docs/design.md#postgresql-storage)
for grants, rollback order and the transactional move.

Mount the handler directly or use `http.StripPrefix("/auth", handler)`
under `/auth/`. Configure an exact HTTPS origin without a trailing slash.
Choose distinct cookie names with the `__Host-` prefix and nonempty suffixes.
Reserve the hostname for trusted services on every HTTPS port.
Copy the readable CSRF cookie to
`X-CSRF-Token` for deletion, key writes, confirmation requests, logout and password changes. Keep application permissions
separate and treat signup email as unverified. Read the
[security guidance](SECURITY.md) before reporting a vulnerability.

## License

[Apache-2.0](LICENSE)

## Sign in with a provider

To enable Google in the example, register
`https://localhost:8443/v1/oidc/google/callback` for a web client.
Set `ACCOUNTS_GOOGLE_CLIENT_ID` and point `ACCOUNTS_GOOGLE_SECRET_FILE`
at its private secret file before starting the server. Leave both unset
to run offline. In the browser, post `{"provider":"google"}` as JSON to
`/v1/sessions/oidc/start` and navigate to `authorization_url`. A 202
requires the existing second factor. To link an existing account, sign in
first and use `/v1/accounts/current/oidc/start` with the CSRF header.

See [provider setup](docs/design.md#openid-connect) for Google, Microsoft,
Apple and generic issuers such as Keycloak. Keep calendar consent separate.
Enable [Apple revocation](docs/design.md#apple-revocation) to revoke access during account deletion.
