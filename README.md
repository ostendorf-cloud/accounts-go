# accounts-go

Add password signup, login and browser sessions to a Go app with PostgreSQL.
The app supplies its own admission policy and rate limiter. Compatibility
starts at 1.0.0. See the [concept](CONCEPT.md), [design](docs/design.md)
and [HTTP contract](api/openapi.yaml).

## Try it locally

Use Go 1.27.5, OpenSSL and an empty disposable PostgreSQL database.
Set the standard pgx connection variables such as PGHOST, PGUSER and
PGDATABASE. The role must be able to create tables in public. From the
checkout, run the following in a shell.

```sh
export PGDATABASE=accounts_demo
createdb "$PGDATABASE"
demo=$(mktemp -d)
export ACCOUNTS_CERT="$demo/cert.pem" ACCOUNTS_KEY="$demo/key.pem"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost \
  -keyout "$ACCOUNTS_KEY" -out "$ACCOUNTS_CERT"
go run ./examples/basic &
```

Wait for the server to start. The example listens on loopback, admits
everyone and shares a limit of 20 password attempts per minute. Use only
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

## Integrate

Import `github.com/ostendorf-cloud/accounts-go`. Follow the
[example](examples/basic/main.go) to construct the service. Run
`accounts.Migrate(ctx, pool)` once per deployment before serving requests.
It supports out-of-order migrations and tracks them in accounts_go_version.
Use a trusted public search path. To reverse one migration, stop traffic and
call `accounts.Rollback(ctx, pool)`. The initial rollback moves both tables
to accounts_go_rollback. Reapply with Migrate to recover them.

Mount the handler directly or use `http.StripPrefix("/auth", handler)`
under `/auth/`. Configure an exact HTTPS origin without a trailing slash.
Choose distinct cookie names with the `__Host-` prefix and nonempty suffixes.
Reserve the hostname for trusted services on every HTTPS port.
Copy the readable CSRF cookie to
`X-CSRF-Token` for logout and password changes. Keep application permissions
separate and treat signup email as unverified. Read the
[security guidance](SECURITY.md) before reporting a vulnerability.

## License

[Apache-2.0](LICENSE)
