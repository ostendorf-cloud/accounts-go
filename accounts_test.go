// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"github.com/pquerna/otp/hotp"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func config(store Store) Config {
	return Config{Store: store, Clock: &clock{time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}, Lifetime: time.Hour, Admit: func(context.Context, Account) bool { return true }, Allow: func(context.Context, string) bool { return true }}
}

func TestLegacy(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	store := NewPostgres(pool)
	cfg := config(store)
	service, err := New(cfg)
	must(t, err)
	const email = "Reader@example.org"
	const key = "reader@example.org"
	const value = "legacy phrase"
	id := uuid.MustParse("54e54171-64ac-4739-a5b1-bb88ee9a78a3")
	salt := []byte("syntheticfixture")
	enc := base64.RawStdEncoding
	hash := "$argon2id$v=19$m=19456,t=2,p=1$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(argon2.IDKey([]byte(value), salt, 2, 19456, 1, 32))
	now := cfg.Clock.Now()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	digest := sha256.Sum256([]byte(token))
	must(t, store.Create(ctx, Credential{Account{id, email}, key, &hash}, Session{uuid.New(), digest, [32]byte{1}, now, now.Add(time.Hour)}))
	a, err := service.Current(ctx, token)
	must(t, err)
	g, err := service.Login(ctx, " READER@example.org ", value)
	must(t, err)
	c, err := store.Find(ctx, key)
	must(t, err)
	if a.ID != id || g.Account != a || *c.PasswordHash != hash {
		t.Fatal("import changed")
	}
	for _, input := range []string{key, "absent@example.org"} {
		if _, err = service.Login(ctx, input, "incorrect"); !errors.Is(err, ErrUnauthorized) {
			t.Fatal(err)
		}
	}
	cfg.Clock.(*clock).now = now.Add(time.Hour)
	if _, err = service.Current(ctx, g.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expiry", err)
	}
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL")
	must(t, err)
	if _, err = service.Login(ctx, key, value); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("passwordless", err)
	}
}

// Pause after verification to force an otherwise rare interleaving.
type delayedStore struct {
	Store
	ready, resume chan struct{}
}

func (d delayedStore) Issue(ctx context.Context, c Credential, s Session) error {
	close(d.ready)
	<-d.resume
	return d.Store.Issue(ctx, c, s)
}

func TestStaleLogin(t *testing.T) {
	for _, change := range []string{"password", "delete"} {
		t.Run(change, func(t *testing.T) {
			pool := database(t)
			ctx := t.Context()
			d := delayedStore{NewPostgres(pool), make(chan struct{}), make(chan struct{})}
			s, err := New(config(d))
			must(t, err)
			const value = "example password"
			g, err := s.Signup(ctx, "a@example.org", value)
			must(t, err)
			result := make(chan error, 1)
			go func() { _, err := s.Login(ctx, g.Account.Email, value); result <- err }()
			select {
			case <-d.ready:
			case err := <-result:
				t.Fatal(err)
			}
			if change == "password" {
				err = s.ChangePassword(ctx, g.Token, g.CSRF, "updated phrase", CredentialProof{Password: value})
			} else {
				owner, e := New(config(d.Store))
				must(t, e)
				err = accepted(deleting(t, owner).DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: value}))
			}
			close(d.resume)
			must(t, err)
			if err = <-result; !errors.Is(err, ErrUnauthorized) {
				t.Fatal("stale login", err)
			}
			if _, err = s.Current(ctx, g.Token); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("old session", err)
			}
		})
	}
}

func TestRevokedSnapshot(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	store := NewPostgres(pool)
	cfg := config(store)
	s, err := New(cfg)
	must(t, err)
	g, err := s.Signup(ctx, "revoked@example.org", "synthetic password")
	must(t, err)
	h := sha256.Sum256([]byte(g.Token))
	now := cfg.Clock.Now()
	c, _, err := store.Active(ctx, h, now)
	must(t, err)
	must(t, s.Logout(ctx, g.Token, g.CSRF))
	if err = store.ReplacePassword(ctx, c, h, "unused", cfg.Clock, Authorization{MaxAge: time.Minute}); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked change", err)
	}
}

const (
	factorEmail    = "reader@example.org"
	factorPassword = "synthetic example"
)

func testKeys() TOTPConfig {
	return TOTPConfig{Issuer: "Example", CurrentVersion: "current", Key: func(v string) []byte {
		if v == "current" {
			return make([]byte, 32)
		}
		return nil
	}}
}

func authenticator(t *testing.T, uri string, now time.Time) string {
	t.Helper()
	u, err := url.Parse(uri)
	must(t, err)
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Query().Get("issuer") != "Example" || len(u.Query().Get("secret")) != 32 {
		t.Fatal("provisioning")
	}
	code, err := hotp.GenerateCode(u.Query().Get("secret"), uint64(now.Unix()/30))
	must(t, err)
	return code
}

func challengeFor(t *testing.T, s *Service) string {
	t.Helper()
	g, err := s.Login(t.Context(), factorEmail, factorPassword)
	var required *ChallengeRequired
	if g != (Grant{}) || !errors.As(err, &required) || !required.ExpiresAt.Equal(s.cfg.Clock.Now().Add(5*time.Minute)) {
		t.Fatal("challenge expected", err)
	}
	return required.Challenge
}

func expectError(t *testing.T, got, want error) {
	t.Helper()
	if !errors.Is(got, want) {
		t.Fatalf("got %v want %v", got, want)
	}
}

func TestFactorConfig(t *testing.T) {
	t.Parallel()
	plain := struct{ Store }{NewPostgres(nil)}
	_, err := NewWithTOTP(config(plain), testKeys())
	expectError(t, err, ErrInvalid)
	for _, tc := range []TOTPConfig{{}, {Issuer: "bad:name", CurrentVersion: "current", Key: testKeys().Key}, {Issuer: "Example", CurrentVersion: "missing", Key: testKeys().Key}} {
		_, err = NewWithTOTP(config(plain.Store), tc)
		expectError(t, err, ErrInvalid)
	}
	const hidden = "private-value"
	for _, v := range []any{&EmailPasskeyRequired{Challenge: hidden}, &ChallengeRequired{Challenge: hidden}, Provisioning{URI: hidden}, RecoveryCodes{[]string{hidden}}, Proof{TOTPCode: hidden}, Grant{Token: hidden}} {
		b, err := json.Marshal(v)
		must(t, err)
		if strings.Contains(fmt.Sprintf("%+v %#v %s", v, v, b), hidden) {
			t.Fatal("secret printed")
		}
	}
}

func TestFactorLifecycle(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	clock := cfg.Clock.(*clock)
	admitted, allowed := true, true
	cfg.Admit = func(context.Context, Account) bool { return admitted }
	cfg.Allow = func(context.Context, string) bool { return allowed }
	s, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	code := authenticator(t, pending.URI, clock.now)
	_, err = s.ConfirmTOTP(ctx, other.Token, other.CSRF, code)
	expectError(t, err, ErrUnauthorized)
	clock.now = pending.ExpiresAt
	_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, pending.URI, clock.now))
	expectError(t, err, ErrUnauthorized)
	pending, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	code = authenticator(t, pending.URI, clock.now)
	delayed := delayedStore{cfg.Store, make(chan struct{}), make(chan struct{})}
	plain, err := New(config(delayed))
	must(t, err)
	result := make(chan error, 1)
	go func() { _, err := plain.Login(ctx, factorEmail, factorPassword); result <- err }()
	<-delayed.ready
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, code)
	close(delayed.resume)
	must(t, err)
	expectError(t, <-result, ErrUnauthorized)
	_, err = s.Current(ctx, other.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	expectError(t, err, ErrFreshAuthenticationRequired)
	h := challengeFor(t, s)
	_, err = s.Current(ctx, h)
	expectError(t, err, ErrUnauthorized)
	proof := Proof{RecoveryCode: codes.Codes[0]}
	admitted = false
	_, err = s.CompleteLogin(ctx, h, proof)
	expectError(t, err, ErrForbidden)
	admitted = true
	replica, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	for i := range 5 {
		_, err = replica.CompleteLogin(ctx, h, Proof{TOTPCode: code})
		if i == 4 {
			expectError(t, err, ErrLimited)
		} else {
			expectError(t, err, ErrUnauthorized)
		}
	}
	expectError(t, s.DisableTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword, Factor: proof}), ErrLimited)
	_, err = s.CompleteLogin(ctx, challengeFor(t, s), proof)
	expectError(t, err, ErrLimited)
	clock.now = clock.now.Add(15 * time.Minute)
	_, err = s.CompleteLogin(ctx, h, proof)
	expectError(t, err, ErrUnauthorized)
	h = challengeFor(t, s)
	allowed = false
	expectError(t, s.DisableTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword, Factor: proof}), ErrLimited)
	allowed = true
	expectError(t, s.DisableTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: "wrong", Factor: proof}), ErrUnauthorized)
	expectError(t, s.DisableTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword, Factor: Proof{}}), ErrUnauthorized)
	must(t, s.DisableTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword, Factor: proof}))
	_, err = s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	next, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword})
	must(t, err)
	fresh, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, next.URI, clock.now))
	must(t, err)
	proof = Proof{RecoveryCode: fresh.Codes[0]}
	_, err = s.CompleteLogin(ctx, h, proof)
	expectError(t, err, ErrUnauthorized)
	h = challengeFor(t, s)
	_, err = s.CompleteLogin(ctx, h, Proof{RecoveryCode: codes.Codes[1]})
	expectError(t, err, ErrUnauthorized)
	must(t, s.ChangePassword(ctx, g.Token, g.CSRF, "replacement phrase", CredentialProof{Password: factorPassword, Factor: proof}))
	_, err = s.CompleteLogin(ctx, h, proof)
	expectError(t, err, ErrUnauthorized)
}

type revokingStore struct {
	TOTPStore
	revoke func() error
}

func (r revokingStore) ConfirmEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, hashes [][32]byte) error {
	if err := r.revoke(); err != nil {
		return err
	}
	return r.TOTPStore.ConfirmEnrollment(ctx, c, h, clock, v, hashes)
}

func wrongAuthenticatorCode(t *testing.T, uri string, now time.Time) string {
	t.Helper()
	validCodes := map[string]bool{}
	for _, offset := range []time.Duration{-30 * time.Second, 0, 30 * time.Second} {
		validCodes[authenticator(t, uri, now.Add(offset))] = true
	}
	wrong := "000000"
	for n := 1; validCodes[wrong]; n++ {
		wrong = fmt.Sprintf("%06d", n)
	}
	return wrong
}

func TestPendingAttempts(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	s, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	for i := range 5 {
		pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
		must(t, err)
		wrong := wrongAuthenticatorCode(t, pending.URI, cfg.Clock.Now())
		_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, wrong)
		if i == 4 {
			expectError(t, err, ErrLimited)
		} else {
			expectError(t, err, ErrUnauthorized)
		}
	}
	_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	expectError(t, err, ErrLimited)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(15 * time.Minute)
	pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword})
	must(t, err)
	cfg.Store = revokingStore{cfg.Store.(TOTPStore), func() error { return s.Logout(ctx, g.Token, g.CSRF) }}
	replica, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	_, err = replica.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, pending.URI, cfg.Clock.Now()))
	expectError(t, err, ErrUnauthorized)
}

func TestPasskeyConfig(t *testing.T) {
	t.Parallel()
	plain, err := New(config(NewPostgres(nil)))
	must(t, err)
	_, err = plain.BeginPasskeyLogin(t.Context(), rpOrigin)
	expectError(t, err, ErrForbidden)
	for name, change := range map[string]func(*PasskeyConfig){
		"missing RP":      func(c *PasskeyConfig) { c.RPID = "" },
		"public suffix":   func(c *PasskeyConfig) { c.RPID = "org" },
		"foreign RP":      func(c *PasskeyConfig) { c.RPID = "ample.org" },
		"name":            func(c *PasskeyConfig) { c.DisplayName = " " },
		"cookie":          func(c *PasskeyConfig) { c.CookieName = "__Host-" },
		"missing origins": func(c *PasskeyConfig) { c.Origins = nil },
		"HTTP":            func(c *PasskeyConfig) { c.Origins = []string{"http://example.org"} },
		"path":            func(c *PasskeyConfig) { c.Origins = []string{rpOrigin + "/"} },
		"port":            func(c *PasskeyConfig) { c.Origins = []string{rpOrigin + ":65536"} },
	} {
		t.Run(name, func(t *testing.T) {
			c := rpConfig()
			change(&c)
			_, err := plain.WithPasskeys(c)
			expectError(t, err, ErrInvalid)
		})
	}
	enabled, err := plain.WithPasskeys(rpConfig())
	must(t, err)
	_, err = enabled.Handler(rpOrigin, "__Host-passkey", "__Host-proof")
	expectError(t, err, ErrInvalid)
	_, err = enabled.Handler("https://unknown.example.org", "__Host-sid", "__Host-proof")
	expectError(t, err, ErrInvalid)
	_, err = plain.WithPasskeys(PasskeyConfig{RPID: "localhost", DisplayName: "Example", CookieName: "__Host-passkey", Origins: []string{"https://localhost:8443"}})
	must(t, err)
}

func TestOIDCConfig(t *testing.T) {
	ctx := t.Context()
	s, err := New(config(NewPostgres(database(t))))
	must(t, err)
	enabled, f := testProvider(t, s, "https://accounts.google.com")
	for name, change := range map[string]func(*OIDCProvider){
		"issuer":   func(p *OIDCProvider) { p.Issuer = "http://example.org" },
		"tenant":   func(p *OIDCProvider) { p.Issuer = microsoftBase + "unknown/v2.0" },
		"callback": func(p *OIDCProvider) { p.RedirectURI += "?return=other" },
		"provider": func(p *OIDCProvider) { p.ID = "../demo" },
		"secret":   func(p *OIDCProvider) { p.ClientSecret = "" },
		"method":   func(p *OIDCProvider) { p.AuthMethod = "none" },
	} {
		t.Run(name, func(t *testing.T) {
			c := f.config
			change(&c)
			_, err := s.WithOIDC(ctx, "__Host-oidc", c)
			expectError(t, err, ErrInvalid)
		})
	}
	c := rpConfig()
	c.CookieName = "__Host-oidc"
	_, err = enabled.WithPasskeys(c)
	expectError(t, err, ErrInvalid)
	start, err := enabled.StartOIDC(ctx, "demo")
	must(t, err)
	f.prepare(t, start.URL)
	complete := func(id, browser string) error {
		_, err := enabled.CompleteOIDC(ctx, id, browser, f.params.Get("state"), "approved")
		return err
	}
	other, err := enabled.StartOIDC(ctx, "demo")
	must(t, err)
	expectError(t, complete("demo", other.Browser), ErrUnauthorized)
	expectError(t, complete("other", start.Browser), ErrUnauthorized)
	enabled.oidc.providers["demo"].ClientID = "changed"
	expectError(t, complete("demo", start.Browser), ErrUnauthorized)
	enabled.oidc.providers["demo"].ClientID = f.config.ClientID
	expectError(t, complete("demo", start.Browser), ErrUnauthorized)
}

type mailbox struct {
	messages []Message
	send     func(Message) error
}

func (b *mailbox) Send(_ context.Context, m Message) error {
	b.messages = append(b.messages, m)
	if b.send != nil {
		return b.send(m)
	}
	return nil
}

func (b *mailbox) config(ctx context.Context) MailConfig {
	return MailConfig{Mail: b, PasswordReset: true, Submit: func(work func(context.Context)) bool { work(ctx); return true }}
}

func (b *mailbox) take(t *testing.T, purpose MailPurpose, email string) Message {
	t.Helper()
	if len(b.messages) != 1 {
		t.Fatalf("got %d messages for %s", len(b.messages), purpose)
	}
	m := b.messages[0]
	b.messages = nil
	if m.Purpose != purpose || m.Recipient != email || (purpose == NewSignIn || purpose == DeletionCompleted) != (m.Token == "" && m.ExpiresAt.IsZero()) {
		t.Fatal("unexpected message")
	}
	return m
}

func TestMail(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	b := new(mailbox)
	mc := b.config(ctx)
	_, err := NewWithMail(config(struct{ Store }{cfg.Store}), mc)
	expectError(t, err, ErrInvalid)
	for _, bad := range []MailConfig{{Mail: b}, {Submit: mc.Submit}} {
		_, err = NewWithMail(cfg, bad)
		expectError(t, err, ErrInvalid)
	}
	admitted, allowed := true, true
	cfg.Admit = func(context.Context, Account) bool { return admitted }
	cfg.Allow = func(context.Context, string) bool { return allowed }
	s, err := NewWithMail(cfg, mc)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	request := func() Message {
		t.Helper()
		must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
		return b.take(t, Confirmation, factorEmail)
	}
	old := request()
	link := request()
	data, err := json.Marshal(link)
	must(t, err)
	formatted := fmt.Sprintf("%v %#v %d", link, link, link)
	if strings.Contains(formatted, link.Token) || strings.Contains(formatted, link.Recipient) {
		t.Fatal("message formatting exposed private fields")
	}
	if strings.Contains(string(data), link.Token) || link.ExpiresAt.Sub(link.EventTime) != 24*time.Hour {
		t.Fatal("confirmation metadata")
	}
	expectError(t, s.ConfirmEmail(ctx, old.Token), ErrInvalid)
	expectError(t, s.ResetPassword(ctx, link.Token, factorPassword), ErrInvalid)
	admitted = false
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	admitted = true
	allowed = false
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrLimited)
	allowed = true
	now := cfg.Clock.(*clock)
	now.now = link.ExpiresAt
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	now.now = link.EventTime
	race := func(fn func() error) {
		t.Helper()
		results := make(chan error, 2)
		for range 2 {
			go func() { results <- fn() }()
		}
		a, b := <-results, <-results
		if a != nil {
			a, b = b, a
		}
		must(t, a)
		expectError(t, b, ErrInvalid)
	}
	race(func() error { return s.ConfirmEmail(ctx, link.Token) })
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	must(t, s.RequestPasswordReset(ctx, "unknown@example.org"))
	admitted = false
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	admitted = true
	allowed = false
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	allowed = true
	disabled := mc
	disabled.PasswordReset = false
	off, err := NewWithMail(cfg, disabled)
	must(t, err)
	must(t, off.RequestPasswordReset(ctx, factorEmail))
	b.send = func(Message) error { return context.DeadlineExceeded }
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	b.take(t, NewSignIn, factorEmail)
	reset := func() Message {
		t.Helper()
		must(t, s.RequestPasswordReset(ctx, " READER@example.org "))
		return b.take(t, PasswordReset, factorEmail)
	}
	const next = "new password"
	expectError(t, s.ResetPassword(ctx, reset().Token, next), ErrInvalid)
	b.send = func(Message) error {
		b.send = nil
		must(t, s.RequestPasswordReset(ctx, factorEmail))
		return context.DeadlineExceeded
	}
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	if len(b.messages) != 2 {
		t.Fatal("missing replacement")
	}
	first := b.messages[0]
	b.messages = b.messages[1:]
	link = b.take(t, PasswordReset, factorEmail)
	expectError(t, s.ResetPassword(ctx, first.Token, next), ErrInvalid)
	expectError(t, off.ResetPassword(ctx, link.Token, next), ErrInvalid)
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	expectError(t, s.ResetPassword(ctx, link.Token, "short"), ErrInvalid)
	now.now = link.EventTime.Add(30 * time.Minute)
	expectError(t, s.ResetPassword(ctx, link.Token, next), ErrInvalid)
	now.now = link.EventTime
	stale, err := cfg.Store.Find(ctx, factorEmail)
	must(t, err)
	var digest []byte
	must(t, pool.QueryRow(ctx, "SELECT token_hash FROM account_mail_tokens").Scan(&digest))
	if [32]byte(digest) != sha256.Sum256([]byte(link.Token)) {
		t.Fatal("stored digest")
	}
	enabled, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	issue := func(g Grant) (APIKeyGrant, error) {
		return enabled.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	}
	key, err := issue(g)
	must(t, err)
	unrelated, err := s.Signup(ctx, "unrelated@example.org", factorPassword)
	must(t, err)
	separate, err := issue(unrelated)
	must(t, err)
	_, err = pool.Exec(ctx, "ALTER TABLE api_keys ADD CONSTRAINT keep_keys CHECK (revoked_at IS NULL)")
	must(t, err)
	if s.ResetPassword(ctx, link.Token, next) == nil {
		t.Fatal("reset without revocation")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE api_keys DROP CONSTRAINT keep_keys")
	must(t, err)
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	_, err = enabled.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	must(t, err)
	_, err = pool.Exec(ctx, "ALTER TABLE sessions ADD CONSTRAINT keep_live CHECK (revoked_at IS NULL)")
	must(t, err)
	if s.ResetPassword(ctx, link.Token, next) == nil {
		t.Fatal("partial reset")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE sessions DROP CONSTRAINT keep_live")
	must(t, err)
	created := make(chan error, 1)
	go func() { _, err := issue(other); created <- err }()
	race(func() error { return s.ResetPassword(ctx, link.Token, next) })
	if err := <-created; err != nil {
		expectError(t, err, ErrUnauthorized)
	}
	var active int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM api_keys WHERE account_id=$1 AND revoked_at IS NULL", g.Account.ID).Scan(&active))
	if active != 0 {
		t.Fatal("key survived reset")
	}
	_, err = enabled.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	_, err = enabled.VerifyAPIKey(ctx, separate.Secret(), "mcp", "read")
	must(t, err)
	_, err = s.Current(ctx, unrelated.Token)
	must(t, err)
	expectError(t, s.ResetPassword(ctx, link.Token, next), ErrInvalid)
	expectError(t, cfg.Store.Issue(ctx, stale, Session{}), ErrUnauthorized)
	for _, grant := range []Grant{g, other} {
		_, err = s.Current(ctx, grant.Token)
		expectError(t, err, ErrUnauthorized)
	}
	_, err = s.Login(ctx, factorEmail, factorPassword)
	expectError(t, err, ErrUnauthorized)
	g, err = s.Login(ctx, factorEmail, next)
	must(t, err)
	b.take(t, NewSignIn, factorEmail)
	link = reset()
	preserved, err := issue(g)
	must(t, err)
	must(t, s.ChangePassword(ctx, g.Token, g.CSRF, factorPassword, CredentialProof{Password: next}))
	_, err = enabled.VerifyAPIKey(ctx, preserved.Secret(), "mcp", "read")
	must(t, err)
	expectError(t, s.ResetPassword(ctx, link.Token, next), ErrInvalid)
}

func TestMailFactors(t *testing.T) {
	checkMailFactors(t, NewPostgres(database(t)), factorEmail)
}

func checkMailFactors(t *testing.T, store Store, email string) {
	t.Helper()
	ctx := t.Context()
	cfg := config(store)
	s, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	b := new(mailbox)
	s, err = s.WithMail(b.config(ctx))
	must(t, err)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	g, err := s.Signup(ctx, email, factorPassword)
	must(t, err)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, email).Token))
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))
	_, err = assertion(t, s, key, 13, 1)()
	must(t, err)
	b.take(t, NewSignIn, email)
	p, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, p.URI, cfg.Clock.Now()))
	must(t, err)
	must(t, s.RequestPasswordReset(ctx, email))
	must(t, s.ResetPassword(ctx, b.take(t, PasswordReset, email).Token, "changed password"))
	c := cfg.Clock.(*clock)
	c.now = c.now.Add(time.Minute)
	for _, proof := range []Proof{{TOTPCode: authenticator(t, p.URI, c.Now())}, {RecoveryCode: codes.Codes[0]}} {
		_, err = s.Login(ctx, email, "changed password")
		var challenge *ChallengeRequired
		if !errors.As(err, &challenge) || len(b.messages) != 0 {
			t.Fatal("expected pending factor")
		}
		login, err := s.CompleteLogin(ctx, challenge.Challenge, proof)
		must(t, err)
		if login.Account.ID != g.Account.ID {
			t.Fatal("wrong factor account")
		}
		b.take(t, NewSignIn, email)
	}
}

func TestMailProvider(t *testing.T) {
	ctx := t.Context()
	b := new(mailbox)
	base, err := NewWithMail(config(NewPostgres(database(t))), b.config(ctx))
	must(t, err)
	s, f := testProvider(t, base, microsoftBase+tenantID+"/v2.0")
	f.claims["tid"] = tenantID
	f.keyIssuer = microsoftBase + "{tenantid}/v2.0"
	g, err := f.login(t, s)
	must(t, err)
	_, err = f.login(t, s)
	must(t, err)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, g.Account.Email).Token))
	must(t, s.RequestPasswordReset(ctx, g.Account.Email))
	_, err = f.login(t, s)
	must(t, err)
	b.take(t, NewSignIn, g.Account.Email)
}

func TestFactorReplacement(t *testing.T) {
	ctx := t.Context()
	s, _, g, _ := passkeySetup(t)
	old := confirmForDeletion(t, s, g)
	check := func(token string, enabled bool, n int64) {
		t.Helper()
		page, err := s.AccountSignInMethods(ctx, token, 64, "")
		must(t, err)
		if page.TotpEnabled != enabled || page.RecoveryCodesRemaining != n {
			t.Fatal("replacement state")
		}
	}
	proof := func(i int) CredentialProof {
		return CredentialProof{Password: factorPassword, Factor: Proof{RecoveryCode: old.Codes[i]}}
	}
	_, err := s.RegenerateRecoveryCodes(ctx, g.Token, g.CSRF, CredentialProof{})
	expectError(t, err, ErrFreshAuthenticationRequired)
	pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, proof(0))
	must(t, err)
	check(g.Token, true, 9)
	now := s.cfg.Clock.Now()
	_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, wrongAuthenticatorCode(t, pending.URI, now))
	expectError(t, err, ErrUnauthorized)
	other, err := s.CompleteLogin(ctx, challengeFor(t, s), proof(1).Factor)
	must(t, err)
	before := challengeFor(t, s)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, pending.URI, now))
	must(t, err)
	_, err = s.Current(ctx, other.Token)
	expectError(t, err, ErrUnauthorized)
	check(g.Token, true, 10)
	_, err = s.CompleteLogin(ctx, before, proof(2).Factor)
	expectError(t, err, ErrUnauthorized)
	_, err = s.RegenerateRecoveryCodes(ctx, g.Token, g.CSRF, proof(2))
	expectError(t, err, ErrUnauthorized)
	p := CredentialProof{Password: factorPassword, Factor: Proof{RecoveryCode: codes.Codes[0]}}
	next, err := s.RegenerateRecoveryCodes(ctx, g.Token, g.CSRF, p)
	must(t, err)
	p.Factor.RecoveryCode = codes.Codes[1]
	expectError(t, s.DisableTOTP(ctx, g.Token, g.CSRF, p), ErrUnauthorized)
	fresh, err := s.CompleteLogin(ctx, challengeFor(t, s), Proof{RecoveryCode: next.Codes[0]})
	must(t, err)
	_, err = s.RegenerateRecoveryCodes(ctx, fresh.Token, fresh.CSRF, CredentialProof{})
	must(t, err)
	must(t, s.DisableTOTP(ctx, fresh.Token, fresh.CSRF, CredentialProof{}))
	check(fresh.Token, false, 0)
	_, err = s.BeginTOTP(ctx, fresh.Token, fresh.CSRF, CredentialProof{})
	expectError(t, err, ErrFreshAuthenticationRequired)
}

func TestCredentialChanges(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, _, g, f := passkeySetup(t)
	s, _ = testProvider(t, s, "https://accounts.google.com")
	s, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	c := s.cfg.Clock.(*clock)
	c.now = c.now.Add(11 * time.Minute)
	for _, tc := range []struct {
		operation CredentialOperation
		run       func(CredentialProof) error
	}{
		{RegisterPasskey, func(p CredentialProof) error {
			_, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, p)
			return err
		}},
		{RemovePasskey, func(p CredentialProof) error { return s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), p) }},
		{LinkOIDC, func(p CredentialProof) error { _, err := s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, p); return err }},
		{UnlinkOIDC, func(p CredentialProof) error { return s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, p) }},
		{ChangePassword, func(p CredentialProof) error { return s.ChangePassword(ctx, g.Token, g.CSRF, "updated password", p) }},
		{SetupTOTP, func(p CredentialProof) error { _, err := s.BeginTOTP(ctx, g.Token, g.CSRF, p); return err }},
		{DisableTOTP, func(p CredentialProof) error { return s.DisableTOTP(ctx, g.Token, g.CSRF, p) }},
		{RegenerateCodes, func(p CredentialProof) error {
			_, err := s.RegenerateRecoveryCodes(ctx, g.Token, g.CSRF, p)
			return err
		}},
		{CreateAPIKey, func(p CredentialProof) error {
			_, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "report", "read", nil, p)
			return err
		}},
	} {
		t.Run(string(tc.operation), func(t *testing.T) {
			expectError(t, tc.run(CredentialProof{}), ErrFreshAuthenticationRequired)
		})
	}
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	_, err = s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, CredentialProof{Password: factorPassword})
	must(t, err)
}

func TestCredentialProofRedaction(t *testing.T) {
	t.Parallel()
	const value = "redaction fixture"
	for _, input := range []any{CredentialProof{Password: value, Challenge: value, Factor: Proof{RecoveryCode: value}}, CredentialChallenge{Challenge: value}} {
		data, err := json.Marshal(input)
		must(t, err)
		if strings.Contains(fmt.Sprintf("%v %#v %s", input, input, data), value) {
			t.Fatal("exposed proof")
		}
	}
}

func TestSetupThrottleAfterRemoval(t *testing.T) {
	for _, op := range []CredentialOperation{RemovePasskey, UnlinkOIDC} {
		t.Run(string(op), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, _, g, key := passkeySetup(t)
			if op == RemovePasskey {
				must(t, enrollKey(t, s, g, key))
			} else {
				var f *testIssuer
				s, f = testProvider(t, s, "https://accounts.google.com")
				link, err := s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, CredentialProof{})
				must(t, err)
				f.prepare(t, link.URL)
				_, err = s.CompleteOIDC(ctx, "demo", link.Browser, f.params.Get("state"), "approved")
				must(t, err)
			}
			c := s.cfg.Clock.(*clock)
			pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
			must(t, err)
			failSetup(t, s, g, pending.URI, 0, 5)
			if op == RemovePasskey {
				must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}))
			} else {
				must(t, s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{}))
			}
			_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, pending.URI, c.now))
			expectError(t, err, ErrUnauthorized)
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
			expectError(t, err, ErrLimited)
			c.now = c.now.Add(15*time.Minute - time.Second)
			proof := CredentialProof{Password: factorPassword}
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			expectError(t, err, ErrLimited)
			c.now = c.now.Add(time.Second)
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			must(t, err)
		})
	}
}

func TestSetupThrottleAfterPasswordReplacement(t *testing.T) {
	for _, path := range []string{"change", "reset"} {
		t.Run(path, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, _, g, _ := passkeySetup(t)
			b := new(mailbox)
			s, err := s.WithMail(b.config(ctx))
			must(t, err)
			if path == "reset" {
				must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
				must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, factorEmail).Token))
			}
			c := s.cfg.Clock.(*clock)
			setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
			must(t, err)
			failSetup(t, s, g, setup.URI, 0, 5)
			const next = "replacement phrase"
			if path == "reset" {
				must(t, s.RequestPasswordReset(ctx, factorEmail))
				must(t, s.ResetPassword(ctx, b.take(t, PasswordReset, factorEmail).Token, next))
			} else {
				must(t, s.ChangePassword(ctx, g.Token, g.CSRF, next, CredentialProof{}))
			}
			g, err = s.Login(ctx, factorEmail, next)
			must(t, err)
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
			expectError(t, err, ErrLimited)
			c.now = c.now.Add(15*time.Minute - time.Second)
			proof := CredentialProof{Password: next}
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			expectError(t, err, ErrLimited)
			c.now = c.now.Add(time.Second)
			_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			must(t, err)
		})
	}
}

func failSetup(t *testing.T, s *Service, g Grant, uri string, previous, total int) {
	t.Helper()
	wrong := wrongAuthenticatorCode(t, uri, s.cfg.Clock.Now())
	for i := previous + 1; i <= total; i++ {
		want := ErrUnauthorized
		if i == 5 {
			want = ErrLimited
		}
		_, err := s.ConfirmTOTP(t.Context(), g.Token, g.CSRF, wrong)
		expectError(t, err, want)
	}
}

func TestPruneExpiredSetup(t *testing.T) {
	for _, attempts := range []int{1, 5} {
		t.Run(fmt.Sprint(attempts), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, pool, g, _ := passkeySetup(t)
			c := s.cfg.Clock.(*clock)
			proof := CredentialProof{Password: factorPassword}
			setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			must(t, err)
			failSetup(t, s, g, setup.URI, 0, attempts)
			c.now = c.now.Add(10 * time.Minute)
			_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, proof)
			must(t, err)
			var retained bool
			must(t, pool.QueryRow(ctx, `SELECT stage='throttle' AND key_version IS NULL
				AND secret_ciphertext IS NULL AND credential_digest IS NULL AND verified IS NULL
				AND failed_attempts=$1 FROM credential_authorizations WHERE operation='setup_totp'`, attempts).Scan(&retained))
			if !retained {
				t.Fatal("expected only the setup throttle to remain")
			}
			setup, err = s.BeginTOTP(ctx, g.Token, g.CSRF, proof)
			if attempts == 5 {
				expectError(t, err, ErrLimited)
			} else {
				must(t, err)
				failSetup(t, s, g, setup.URI, attempts, 5)
			}
		})
	}
}

func TestMethodFactors(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, key := passkeySetup(t)
	closed, err := s.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	must(t, err)
	must(t, enrollKey(t, s, g, key))
	expectError(t, closed.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}), ErrConflict)
	check := func(enabled bool, count int64) {
		t.Helper()
		got, err := closed.AccountSignInMethods(ctx, g.Token, 64, "")
		must(t, err)
		if !got.PasswordSet || got.TotpEnabled != enabled || got.RecoveryCodesRemaining != count {
			t.Fatal("factor state", got.TotpEnabled, got.RecoveryCodesRemaining)
		}
	}
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	check(false, 0)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	check(true, 10)
	challenge := challengeFor(t, s)
	proof := Proof{RecoveryCode: codes.Codes[0]}
	_, err = closed.CompleteLogin(ctx, challenge, proof)
	expectError(t, err, ErrForbidden)
	check(true, 10)
	_, err = s.CompleteLogin(ctx, challenge, proof)
	must(t, err)
	check(true, 9)
	_, err = pool.Exec(ctx, `INSERT INTO totp_recovery_codes(id,enrollment_id,code_hash,created_at,updated_at)
 SELECT gen_random_uuid(),id,sha256(int4send(i)),created_at,created_at FROM totp_enrollments CROSS JOIN generate_series(1,3) i WHERE confirmed_at IS NOT NULL AND retired_at IS NULL`)
	must(t, err)
	check(true, 12)
}

func emailService(t *testing.T, s *Service, b *mailbox) *Service {
	t.Helper()
	withMail, err := s.WithMail(b.config(t.Context()))
	must(t, err)
	enabled, err := withMail.WithEmailSignIn()
	must(t, err)
	if withMail.SignInMethods().EmailSignIn || !enabled.SignInMethods().EmailSignIn {
		t.Fatal("email sign-in copy")
	}
	return enabled
}

func verifiedEmailService(t *testing.T, s *Service, g Grant, b *mailbox) *Service {
	t.Helper()
	ctx := t.Context()
	s = emailService(t, s, b)
	must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
	if len(b.messages) != 0 {
		t.Fatal("unconfirmed sign-in")
	}
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	link := b.take(t, Confirmation, g.Account.Email)
	_, err := s.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	must(t, s.ConfirmEmail(ctx, link.Token))
	return s
}

func TestEmailSignIn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	store := NewPostgres(pool)
	b := new(mailbox)
	legacy, err := NewWithMail(config(struct {
		Store
		MailStore
	}{store, store.(MailStore)}), b.config(ctx))
	must(t, err)
	_, err = legacy.WithEmailSignIn()
	expectError(t, err, ErrInvalid)
	cfg := config(store)
	var admitted Account
	deny := false
	cfg.Admit = func(_ context.Context, a Account) bool { admitted = a; return !deny }
	var charge string
	cfg.Allow = func(_ context.Context, k string) bool { charge = k; return true }
	base, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	_, err = base.WithEmailSignIn()
	expectError(t, err, ErrInvalid)
	s, err := emailService(t, base, b).WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	must(t, err)
	closed, err := s.WithSignInPolicy(SignInPolicy{DisableSignup: true, DisablePasswordLogin: true})
	must(t, err)
	if m := closed.SignInMethods(); !m.EmailSignIn || m.Signup || m.Password {
		t.Fatal("email-only policy")
	}
	must(t, closed.RequestEmailSignIn(ctx, factorEmail))
	deny = true
	must(t, s.RequestEmailSignIn(ctx, factorEmail))
	deny = false
	const recipient = "Reader@example.org"
	must(t, s.RequestEmailSignIn(ctx, " "+recipient+" "))
	link := b.take(t, EmailSignIn, recipient)
	proposal := admitted
	if charge != factorEmail || !link.ExpiresAt.Equal(cfg.Clock.Now().Add(15*time.Minute)) || strings.Contains(fmt.Sprintf("%#v", link), link.Token) {
		t.Fatal("mail metadata")
	}
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	for _, svc := range []*Service{base, closed, s} {
		deny = svc == s
		_, err = svc.ConfirmEmailSignIn(ctx, link.Token)
		expectError(t, err, ErrInvalid)
	}
	deny = false
	if charge != string(EmailSignIn) {
		t.Fatal("source limit")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE sessions ADD CONSTRAINT refuse CHECK (false)")
	must(t, err)
	if _, err = s.ConfirmEmailSignIn(ctx, link.Token); err == nil {
		t.Fatal("session failure")
	}
	_, err = store.Find(ctx, factorEmail)
	expectError(t, err, ErrUnauthorized)
	_, err = pool.Exec(ctx, "ALTER TABLE sessions DROP CONSTRAINT refuse")
	must(t, err)
	g, err := s.ConfirmEmailSignIn(ctx, link.Token)
	must(t, err)
	c, err := store.Find(ctx, factorEmail)
	must(t, err)
	if g.Account != proposal || admitted != proposal || c.PasswordHash != nil || len(b.messages) != 0 {
		t.Fatal("proposal changed")
	}
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	clock := cfg.Clock.(*clock)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, clock.now))
	must(t, err)
	plain, err := New(cfg)
	must(t, err)
	plain = emailService(t, plain, b)
	for i := range 2 {
		clock.now = clock.now.Add(time.Minute)
		must(t, closed.RequestEmailSignIn(ctx, factorEmail))
		link = b.take(t, EmailSignIn, recipient)
		_, err = plain.ConfirmEmailSignIn(ctx, link.Token)
		expectError(t, err, ErrInvalid)
		empty, err := closed.ConfirmEmailSignIn(ctx, link.Token)
		var required *ChallengeRequired
		if !errors.As(err, &required) || empty != (Grant{}) || len(b.messages) != 0 {
			t.Fatal("challenge expected", err)
		}
		var count int
		must(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&count))
		if count != i+1 {
			t.Fatal("session before factor")
		}
		proof := Proof{TOTPCode: authenticator(t, setup.URI, clock.now)}
		if i == 1 {
			proof = Proof{RecoveryCode: codes.Codes[0]}
		}
		_, err = base.CompleteLogin(ctx, required.Challenge, proof)
		expectError(t, err, ErrUnauthorized)
		deny = true
		_, err = s.CompleteLogin(ctx, required.Challenge, proof)
		expectError(t, err, ErrForbidden)
		deny = false
		_, err = s.CompleteLogin(ctx, required.Challenge, proof)
		must(t, err)
		b.take(t, NewSignIn, recipient)
		_, err = s.CompleteLogin(ctx, required.Challenge, proof)
		expectError(t, err, ErrUnauthorized)
	}
	must(t, s.RequestEmailSignIn(ctx, factorEmail))
	link = b.take(t, EmailSignIn, recipient)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	var pending *ChallengeRequired
	if !errors.As(err, &pending) {
		t.Fatal("expected a challenge", err)
	}
	_, err = pool.Exec(ctx, "UPDATE accounts SET email_verified_at=email_verified_at+interval '1 second'")
	must(t, err)
	_, err = s.CompleteLogin(ctx, pending.Challenge, Proof{RecoveryCode: codes.Codes[1]})
	expectError(t, err, ErrUnauthorized)
}

func TestEmailSignInOrder(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	clock := cfg.Clock.(*clock)
	b := new(mailbox)
	mc := b.config(ctx)
	var jobs []func(context.Context)
	mc.Submit = func(job func(context.Context)) bool { jobs = append(jobs, job); return true }
	base, err := NewWithMail(cfg, mc)
	must(t, err)
	s, err := base.WithEmailSignIn()
	must(t, err)
	request := func() func(context.Context) {
		t.Helper()
		must(t, s.RequestEmailSignIn(ctx, factorEmail))
		return jobs[len(jobs)-1]
	}
	send := func() Message { t.Helper(); request()(ctx); return b.take(t, EmailSignIn, factorEmail) }
	invalid := func(m Message) {
		t.Helper()
		_, err := s.ConfirmEmailSignIn(ctx, m.Token)
		expectError(t, err, ErrInvalid)
	}
	stale := request()
	first := send()
	b.send = func(Message) error { return errors.New("delivery failed") }
	failed := send()
	stale(ctx)
	invalid(first)
	invalid(failed)
	b.send = nil
	expired := send()
	delayed := request()
	must(t, s.RequestEmailSignIn(ctx, "abandoned@example.org"))
	jobs[len(jobs)-1](ctx)
	b.take(t, EmailSignIn, "abandoned@example.org")
	clock.now = expired.ExpiresAt
	delayed(ctx)
	var pruned bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE email_sign_ins)").Scan(&pruned))
	if !pruned || len(b.messages) != 0 {
		t.Fatal("expired job or abandoned proposal survived")
	}
	invalid(expired)
	late := request()
	current := send()
	results := make(chan error, 2)
	for range 2 {
		go func() { _, err := s.ConfirmEmailSignIn(ctx, current.Token); results <- err }()
	}
	a, z := <-results, <-results
	if a != nil {
		a, z = z, a
	}
	must(t, a)
	expectError(t, z, ErrInvalid)
	late(ctx)
	old := send()
	fresh := send()
	digest := sha256.Sum256([]byte(old.Token))
	must(t, s.emailLinks.ForgetEmailSignIn(ctx, digest))
	invalid(old)
	_, err = s.ConfirmEmailSignIn(ctx, fresh.Token)
	must(t, err)
	jobs[len(jobs)-1](ctx)
	b.take(t, NewSignIn, factorEmail)
	changed := send()
	_, err = pool.Exec(ctx, "UPDATE accounts SET email='other@example.org',email_key='other@example.org'")
	must(t, err)
	invalid(changed)
	competing := send()
	// Hold redemption after candidate lookup so a competing signup can
	// claim the address before the transaction rechecks it.
	entered, release := make(chan struct{}), make(chan struct{})
	waiting := *s
	waiting.cfg.Admit = func(context.Context, Account) bool { close(entered); <-release; return true }
	go func() { _, err := waiting.ConfirmEmailSignIn(ctx, competing.Token); results <- err }()
	<-entered
	_, err = s.Signup(ctx, factorEmail, factorPassword)
	close(release)
	must(t, err)
	expectError(t, <-results, ErrInvalid)
	invalid(competing)
	_, err = pool.Exec(ctx, "UPDATE accounts SET email='moved@example.org',email_key='moved@example.org' WHERE email_key=$1", factorEmail)
	must(t, err)
	invalid(competing)
}

func TestSignupAddressCaseMapping(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	b := new(mailbox)
	s, issuer := testProvider(t, emailService(t, base, b), "https://accounts.google.com")
	for _, email := range []string{
		"\u0130da@example.org",
		"\u212Aay@example.org",
		"user@\u0130nbox.org",
		"user@\u212Aey.org",
	} {
		t.Run(email, func(t *testing.T) {
			expectError(t, s.RequestEmailSignIn(ctx, email), ErrInvalid)
			_, err := s.Signup(ctx, email, factorPassword)
			expectError(t, err, ErrInvalid)
			issuer.claims["email"] = email
			_, err = issuer.login(t, s)
			expectError(t, err, ErrUnauthorized)
		})
	}
	var count int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM accounts").Scan(&count))
	if count != 0 || len(b.messages) != 0 {
		t.Fatalf("got %d accounts and %d messages", count, len(b.messages))
	}
	const allowed = "Éva@Example.org"
	must(t, s.RequestEmailSignIn(ctx, allowed))
	b.take(t, EmailSignIn, allowed)
}

func TestInvitedEmailPruning(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	const address = "expired@example.org"
	must(t, s.RequestEmailSignInInvited(ctx, address, handLink(t, s, g, invitationInput(s))))
	b.take(t, EmailSignIn, address)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(15 * time.Minute)

	// A missing invitation rolls back issuance but must leave cleanup committed.
	must(t, s.RequestEmailSignInInvited(ctx, "other@example.org", InvitedSignup{Token: session.New()}))
	var count int
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM email_sign_ins) + (SELECT count(*) FROM invitation_flows)").Scan(&count))
	if count != 0 || len(b.messages) != 0 {
		t.Fatal("expected expired proof removed and new issuance rolled back")
	}
}

func TestInvitedEmailSignIn(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	b := new(mailbox)
	s = emailService(t, s, b)
	restricted, err := s.WithSignInPolicy(SignInPolicy{SignupMode: SignupInvitationOnly, DisablePasswordLogin: true})
	must(t, err)
	address := "new@example.org"
	v := invitationInput(s)
	v.Email = &address
	input := handLink(t, s, g, v)
	must(t, restricted.RequestEmailSignIn(ctx, address))
	if len(b.messages) != 0 {
		t.Fatal("uninvited mail signup")
	}
	request := func() string {
		t.Helper()
		must(t, restricted.RequestEmailSignInInvited(ctx, address, input))
		return b.take(t, EmailSignIn, address).Token
	}
	old := request()
	fresh := request()
	var flows int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM invitation_flows WHERE kind='email'").Scan(&flows))
	if flows != 1 {
		t.Fatalf("got %d bindings after replacement, want one", flows)
	}
	_, err = s.ConfirmEmailSignIn(ctx, old)
	expectError(t, err, ErrInvalid)
	closed, err := s.WithSignInPolicy(SignInPolicy{SignupMode: SignupClosed})
	must(t, err)
	_, err = closed.ConfirmEmailSignIn(ctx, fresh)
	expectError(t, err, ErrInvalid)
	member, err := restricted.ConfirmEmailSignIn(ctx, fresh)
	must(t, err)
	_, err = s.ConfirmEmailSignIn(ctx, fresh)
	expectError(t, err, ErrInvalid)
	var verified bool
	must(t, pool.QueryRow(ctx, "SELECT email_verified_at IS NOT NULL AND password_hash IS NULL FROM accounts WHERE id=$1", member.Account.ID).Scan(&verified))
	if !verified {
		t.Fatal("mail proof did not verify signup")
	}
	setup, err := s.BeginTOTP(ctx, member.Token, member.CSRF, CredentialProof{})
	must(t, err)
	recovery, err := s.ConfirmTOTP(ctx, member.Token, member.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	input = handLink(t, s, g, v)
	pending, err := closed.ConfirmEmailSignIn(ctx, request())
	var challenge *ChallengeRequired
	if !errors.As(err, &challenge) || pending.Token != "" {
		t.Fatal("missing second factor")
	}
	expectError(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, InvitedSignup{}), ErrInvitationInvalid)
	signed, err := closed.CompleteLogin(ctx, challenge.Challenge, Proof{RecoveryCode: recovery.Codes[0]})
	must(t, err)
	preview, err := closed.PreviewInvitation(ctx, signed.Token, InvitedSignup{})
	must(t, err)
	if preview.Status != "open" {
		t.Fatal("lost invitation after challenge")
	}
	for range 2 {
		must(t, closed.AcceptInvitation(ctx, signed.Token, signed.CSRF, InvitedSignup{}))
	}
	var grants int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM grants").Scan(&grants))
	if grants != 2 {
		t.Fatal("unexpected grants")
	}
}

func TestIdleTimeoutConfig(t *testing.T) {
	t.Parallel()
	c := config(NewPostgres(nil))
	for _, d := range []time.Duration{-1, 10*time.Minute - 1, c.Lifetime + 1} {
		c.IdleTimeout = d
		_, err := New(c)
		expectError(t, err, ErrInvalid)
	}
	c.IdleTimeout = c.Lifetime
	_, err := New(c)
	must(t, err)
	c.Store = struct{ Store }{c.Store}
	_, err = New(c)
	expectError(t, err, ErrInvalid)
	c.IdleTimeout = 0
	_, err = New(c)
	must(t, err)
}

func TestOptionalServerStores(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	legacy := struct{ Store }{NewPostgres(nil)}
	s, err := New(config(legacy))
	must(t, err)
	_, err = s.SignInVerifiedIdentity(ctx, VerifiedIdentity{})
	expectError(t, err, ErrForbidden)
	expectError(t, s.DeleteAccountAsOperator(ctx, uuid.New()), ErrForbidden)
	wrapped := struct {
		Store
		DeletionStore
	}{legacy.Store, legacy.Store.(DeletionStore)}
	s, err = New(config(wrapped))
	must(t, err)
	expectError(t, deleting(t, s).DeleteAccountAsOperator(ctx, uuid.New()), ErrForbidden)
}

func emailPending(t *testing.T, s *Service, b *mailbox, g Grant) *EmailPasskeyRequired {
	t.Helper()
	ctx := t.Context()
	must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
	link := b.take(t, EmailSignIn, g.Account.Email)
	grant, err := s.ConfirmEmailSignIn(ctx, link.Token)
	var pending *EmailPasskeyRequired
	if !errors.As(err, &pending) || grant.Token != "" || len(b.messages) != 0 {
		t.Fatal("expected passkey challenge", err)
	}
	return pending
}

func TestEmailPasskeyFinalGrant(t *testing.T) {
	for _, test := range []string{"concurrent", "expiry", "mailbox", "admission", "TOTP", "changed factor", "wrong browser", "write failure"} {
		t.Run(test, func(t *testing.T) {
			s, pool, g, f := passkeySetup(t)
			b := new(mailbox)
			s, err := verifiedEmailService(t, s, g, b).WithEmailPasskeyFactor()
			must(t, err)
			ctx := t.Context()
			must(t, enrollKey(t, s, g, f))
			selectForEmail(t, s, g, f)
			var proof Proof
			enable := func() {
				t.Helper()
				setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
				must(t, err)
				_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
				must(t, err)
				s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(time.Minute)
				proof.TOTPCode = authenticator(t, setup.URI, s.cfg.Clock.Now())
			}
			if test == "TOTP" {
				enable()
			}
			pending := emailPending(t, s, b, g)
			if pending.TOTPRequired != (test == "TOTP") {
				t.Fatal("wrong TOTP state")
			}
			o, err := s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
			must(t, err)
			body := f.ceremonyResponse(t, o.Options, 13, 2, true)
			finish := func() error {
				grant, codes, err := s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, o.Browser, body, proof)
				if (err == nil) != (grant.Token != "") || len(codes.Codes) != 0 {
					t.Error("wrong grant")
				}
				return err
			}
			expected := 1
			switch test {
			case "concurrent":
				results := make(chan error, 2)
				for range 2 {
					go func() { results <- finish() }()
				}
				a, b := <-results, <-results
				if a != nil {
					a, b = b, a
				}
				must(t, a)
				expectError(t, b, ErrUnauthorized)
				expected++
			case "TOTP":
				must(t, finish())
				expectError(t, finish(), ErrUnauthorized)
				expected++
			case "expiry":
				s.cfg.Clock.(*clock).now = pending.ExpiresAt
				expectError(t, finish(), ErrUnauthorized)
			case "mailbox":
				_, err = pool.Exec(ctx, "UPDATE accounts SET email_verified_at=email_verified_at+interval '1 second' WHERE id=$1", g.Account.ID)
				must(t, err)
				expectError(t, finish(), ErrUnauthorized)
			case "changed factor":
				enable()
				expectError(t, finish(), ErrUnauthorized)
			case "admission":
				s.cfg.Admit = func(context.Context, Account) bool { return false }
				expectError(t, finish(), ErrForbidden)
			case "wrong browser":
				o.Browser = g.Token
				expectError(t, finish(), ErrUnauthorized)
			case "write failure":
				_, err = pool.Exec(ctx, "ALTER TABLE sessions ADD CONSTRAINT refuse_new CHECK (false) NOT VALID")
				must(t, err)
				if finish() == nil {
					t.Fatal("unexpected success")
				}
				var count int
				must(t, pool.QueryRow(ctx, "SELECT sign_count FROM passkey_credentials WHERE account_id=$1", g.Account.ID).Scan(&count))
				if count != 1 {
					t.Fatal("counter committed on failed grant")
				}
			}
			var count int
			must(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&count))
			if count != expected || len(b.messages) != expected-1 {
				t.Fatal("wrong number of sessions or notices")
			}
		})
	}
}

func TestEmailPasskeyInvalidatesEarlierProofs(t *testing.T) {
	s, _, g, f := passkeySetup(t)
	b := new(mailbox)
	s, err := verifiedEmailService(t, s, g, b).WithEmailPasskeyFactor()
	must(t, err)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
	link := b.take(t, EmailSignIn, g.Account.Email)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	var old *ChallengeRequired
	if !errors.As(err, &old) {
		t.Fatal("missing legacy challenge", err)
	}
	must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
	link = b.take(t, EmailSignIn, g.Account.Email)
	other, err := assertion(t, s, f, 13, 0)()
	must(t, err)
	b.take(t, NewSignIn, g.Account.Email)
	selectForEmail(t, s, other, f)
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	_, err = s.CompleteLogin(ctx, old.Challenge, Proof{RecoveryCode: codes.Codes[0]})
	expectError(t, err, ErrUnauthorized)
	if len(b.messages) != 0 {
		t.Fatal("unexpected notice")
	}
}
