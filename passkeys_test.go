// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rpOrigin = "https://example.org"

func rpConfig() PasskeyConfig {
	return PasskeyConfig{RPID: "example.org", DisplayName: "Example", CookieName: "__Host-passkey", Origins: []string{rpOrigin, "https://other.example.org"}}
}

type authenticatorFixture struct {
	id, handle   []byte
	rp, origin   string
	badSignature bool
}

func fixture(id uuid.UUID) authenticatorFixture {
	return authenticatorFixture{[]byte{255, 0, 254}, id[:], "example.org", rpOrigin, false}
}
func encodeID(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (f authenticatorFixture) response(t *testing.T, options []byte, flags byte, count uint32) []byte {
	t.Helper()
	return f.ceremonyResponse(t, options, flags, count, false)
}

func (f authenticatorFixture) ceremonyResponse(t *testing.T, options []byte, flags byte, count uint32, email bool) []byte {
	t.Helper()
	var opts struct {
		PublicKey struct {
			Challenge              string
			User                   struct{ ID string }
			AuthenticatorSelection struct{ ResidentKey, UserVerification string }
			UserVerification       string
			AllowCredentials       []any
		}
	}
	must(t, json.Unmarshal(options, &opts))
	p := opts.PublicKey
	kind := "webauthn.get"
	if flags&64 != 0 {
		kind = "webauthn.create"
		if p.User.ID != encodeID(f.handle) || p.AuthenticatorSelection.ResidentKey != "required" || p.AuthenticatorSelection.UserVerification != "required" {
			t.Fatal("registration options")
		}
	} else if email {
		if p.UserVerification != "required" || len(p.AllowCredentials) == 0 {
			t.Fatal("missing email constraints")
		}
	} else if p.UserVerification != "preferred" || p.AllowCredentials != nil {
		t.Fatal("login options")
	}
	client, err := json.Marshal(map[string]any{"challenge": p.Challenge, "origin": f.origin, "type": kind, "crossOrigin": false})
	must(t, err)
	rp := sha256.Sum256([]byte(f.rp))
	auth := binary.BigEndian.AppendUint32(append(rp[:], flags), count)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	fields := map[string]any{"clientDataJSON": encodeID(client)}
	if flags&64 != 0 {
		cose, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(private.Public().(ed25519.PublicKey))})
		must(t, err)
		auth = append(auth, make([]byte, 16)...)
		auth = binary.BigEndian.AppendUint16(auth, uint16(len(f.id)))
		auth = append(auth, f.id...)
		auth = append(auth, cose...)
		obj, err := cbor.Marshal(map[string]any{"fmt": "none", "attStmt": map[string]any{}, "authData": auth})
		must(t, err)
		fields["attestationObject"] = encodeID(obj)
		fields["transports"] = []string{"internal", "hybrid"}
	} else {
		hash := sha256.Sum256(client)
		signature := ed25519.Sign(private, append(auth, hash[:]...))
		if f.badSignature {
			signature[0] ^= 1
		}
		fields["signature"] = encodeID(signature)
		fields["authenticatorData"] = encodeID(auth)
		if f.handle != nil {
			fields["userHandle"] = encodeID(f.handle)
		}
	}
	raw, err := json.Marshal(map[string]any{"id": encodeID(f.id), "rawId": encodeID(f.id), "type": "public-key", "response": fields, "clientExtensionResults": map[string]any{}})
	must(t, err)
	return raw
}

func passkeySetup(t *testing.T) (*Service, *pgxpool.Pool, Grant, authenticatorFixture) {
	t.Helper()
	pool := database(t)
	s, err := NewWithTOTP(config(NewPostgres(pool)), testKeys())
	must(t, err)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	g, err := s.Signup(t.Context(), factorEmail, factorPassword)
	must(t, err)
	return s, pool, g, fixture(g.Account.ID)
}

func enrollKey(t *testing.T, s *Service, g Grant, f authenticatorFixture) error {
	t.Helper()
	o, err := s.BeginRegistration(t.Context(), g.Token, g.CSRF, rpOrigin, CredentialProof{})
	must(t, err)
	key, err := s.FinishRegistration(t.Context(), g.Token, g.CSRF, rpOrigin, o.Browser, f.response(t, o.Options, 77, 0))
	if err == nil && key.ID != encodeID(f.id) {
		t.Fatal("credential ID")
	}
	return err
}

func assertion(t *testing.T, s *Service, f authenticatorFixture, flags byte, count uint32) func() (Grant, error) {
	t.Helper()
	o, err := s.BeginPasskeyLogin(t.Context(), rpOrigin)
	must(t, err)
	body := f.response(t, o.Options, flags, count)
	ctx := t.Context()
	return func() (Grant, error) { return s.FinishPasskeyLogin(ctx, rpOrigin, o.Browser, body) }
}

func TestPasskeyCounters(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	expectError(t, enrollKey(t, s, g, f), ErrConflict)
	ctx := t.Context()
	_, err := pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL")
	must(t, err)
	for _, tc := range []struct {
		name        string
		count, want uint32
		refuse      bool
	}{
		{"zero", 0, 0, false}, {"zero again", 0, 0, false}, {"increase", 7, 7, false}, {"equal", 7, 7, true}, {"decrease", 6, 7, true}, {"reset", 0, 7, true}, {"increase again", 8, 8, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flags := byte(29)
			if tc.refuse {
				flags = 13
			}
			finish := assertion(t, s, f, flags, tc.count)
			grant, err := finish()
			if tc.refuse {
				expectError(t, err, ErrUnauthorized)
			} else {
				must(t, err)
				if grant.Account != g.Account {
					t.Fatal("owner")
				}
			}
			_, err = finish()
			expectError(t, err, ErrUnauthorized)
			var ok bool
			must(t, pool.QueryRow(ctx, `SELECT credential_id=$1 AND account_id=$2 AND sign_count=$3 AND backup_state AND backup_eligible AND uv_initialized AND octet_length(aaguid)=16 AND transports=ARRAY['internal','hybrid'] FROM passkey_credentials`, f.id, g.Account.ID, tc.want).Scan(&ok))
			if !ok {
				t.Fatal("metadata or count")
			}
		})
	}
	expectError(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}), ErrConflict)
}

func TestPasskeyRefusals(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	for name, change := range map[string]func(*authenticatorFixture){
		"unknown":   func(x *authenticatorFixture) { x.id = []byte("unknown") },
		"omitted":   func(x *authenticatorFixture) { x.handle = nil },
		"handle":    func(x *authenticatorFixture) { x.handle = []byte("wrong") },
		"signature": func(x *authenticatorFixture) { x.badSignature = true },
		"RP":        func(x *authenticatorFixture) { x.rp = "other.example.org" },
		"origin":    func(x *authenticatorFixture) { x.origin = "https://other.example.org" },
	} {
		t.Run(name, func(t *testing.T) {
			x := f
			change(&x)
			finish := assertion(t, s, x, 13, 1)
			for range 2 {
				_, err := finish()
				expectError(t, err, ErrUnauthorized)
			}
		})
	}
	_, err := assertion(t, s, f, 12, 1)()
	expectError(t, err, ErrUnauthorized)
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	o, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
	must(t, err)
	if !bytes.Contains(o.Options, []byte(encodeID(f.id))) {
		t.Fatal("missing exclusion")
	}
	_, err = s.FinishRegistration(ctx, other.Token, other.CSRF, rpOrigin, o.Browser, f.response(t, o.Options, 77, 0))
	expectError(t, err, ErrUnauthorized)
	o, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
	must(t, err)
	_, err = s.FinishPasskeyLogin(ctx, rpOrigin, o.Browser, nil)
	expectError(t, err, ErrUnauthorized)
	first, err := s.BeginPasskeyLogin(ctx, rpOrigin)
	must(t, err)
	second, err := s.BeginPasskeyLogin(ctx, rpOrigin)
	must(t, err)
	_, err = s.FinishPasskeyLogin(ctx, rpOrigin, second.Browser, f.response(t, first.Options, 13, 1))
	expectError(t, err, ErrUnauthorized)
	expired := assertion(t, s, f, 13, 1)
	clock := s.cfg.Clock.(*clock)
	clock.now = clock.now.Add(5 * time.Minute)
	_, err = expired()
	expectError(t, err, ErrUnauthorized)
	finish := assertion(t, s, f, 13, 1)
	s.cfg.Allow = func(context.Context, string) bool { return false }
	_, err = finish()
	expectError(t, err, ErrLimited)
	_, err = s.BeginPasskeyLogin(ctx, rpOrigin)
	expectError(t, err, ErrLimited)
	s.cfg.Allow = func(context.Context, string) bool { return true }
	s.cfg.Admit = func(context.Context, Account) bool { return false }
	_, err = assertion(t, s, f, 13, 1)()
	expectError(t, err, ErrUnauthorized)
	s.cfg.Admit = func(context.Context, Account) bool { return true }
	_, err = pool.Exec(ctx, "UPDATE accounts SET deleted_at=created_at")
	must(t, err)
	_, err = assertion(t, s, f, 13, 1)()
	expectError(t, err, ErrUnauthorized)
}

func TestPasskeyRaces(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	run := func(a, b func() error, want error) {
		t.Helper()
		results := make(chan error, 2)
		go func() { results <- a() }()
		go func() { results <- b() }()
		x, y := <-results, <-results
		if x != nil {
			x, y = y, x
		}
		must(t, x)
		if !errors.Is(y, want) {
			t.Fatalf("second result %v", y)
		}
	}
	login := func(count uint32) func() error {
		finish := assertion(t, s, f, 13, count)
		return func() error { _, err := finish(); return err }
	}
	same := login(0)
	run(same, same, ErrUnauthorized)
	run(login(1), login(1), ErrUnauthorized)
	spare := f
	spare.id = []byte("spare")
	must(t, enrollKey(t, s, g, spare))
	_, err := pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL")
	must(t, err)
	remove := func(id []byte) func() error {
		return func() error { return s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(id), CredentialProof{}) }
	}
	run(remove(f.id), remove(spare.id), ErrConflict)
	keys, _, err := s.ListPasskeys(ctx, g.Token, 64, "")
	must(t, err)
	if len(keys) != 1 {
		t.Fatal("last method")
	}
	f.id = []byte("race")
	must(t, enrollKey(t, s, g, f))
	attempt := login(2)
	result := make(chan error, 1)
	go func() { result <- attempt() }()
	must(t, remove(f.id)())
	if err := <-result; err != nil && !errors.Is(err, ErrUnauthorized) {
		t.Fatal(err)
	}
	expectError(t, login(3)(), ErrUnauthorized)
}

func TestPasskeyRegistration(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	ctx := t.Context()
	for _, flags := range []byte{73, 76} {
		o, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
		must(t, err)
		_, err = s.FinishRegistration(ctx, g.Token, g.CSRF, rpOrigin, o.Browser, f.response(t, o.Options, flags, 0))
		expectError(t, err, ErrUnauthorized)
	}
	must(t, enrollKey(t, s, g, f))
	other, err := s.Signup(ctx, "foreign@example.org", factorPassword)
	must(t, err)
	foreign := fixture(other.Account.ID)
	expectError(t, enrollKey(t, s, other, foreign), ErrConflict)
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}))
	must(t, enrollKey(t, s, g, f))
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash='invalid' WHERE id=$1", g.Account.ID)
	must(t, err)
	expectError(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}), ErrConflict)
	s = verifiedEmailService(t, s, g, new(mailbox))
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}))
}

func TestPasskeyBatches(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	spare := f
	spare.id = []byte("spare")
	must(t, enrollKey(t, s, g, spare))
	// Imported, unusable keys sort before both usable credentials.
	_, err := pool.Exec(ctx, `INSERT INTO passkey_credentials
		(credential_id,account_id,public_key,sign_count,transports,aaguid,backup_eligible,backup_state,uv_initialized,attestation_type,created_at,updated_at)
		SELECT int4send(i),account_id,'x',0,transports,aaguid,false,false,false,attestation_type,created_at,updated_at
		FROM passkey_credentials CROSS JOIN generate_series(1,$1::int) i WHERE credential_id=$2`, keyBatchSize, f.id)
	must(t, err)
	page, next, err := s.ListPasskeys(ctx, g.Token, 64, "")
	must(t, err)
	if len(page) != 64 || next != page[63].ID {
		t.Fatal("expected a full page and a cursor")
	}
	page, next, err = s.ListPasskeys(ctx, g.Token, 64, next)
	must(t, err)
	if len(page) != 2 || page[0].ID != encodeID(spare.id) || page[1].ID != encodeID(f.id) || next != "" {
		t.Fatal("expected only the two remaining credentials")
	}
	opts, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
	must(t, err)
	var options struct {
		PublicKey struct{ ExcludeCredentials []struct{ ID string } }
	}
	must(t, json.Unmarshal(opts.Options, &options))
	excluded := options.PublicKey.ExcludeCredentials
	if len(excluded) != keyBatchSize+2 || excluded[len(excluded)-1].ID != encodeID(f.id) {
		t.Fatal("incomplete exclusions")
	}
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL WHERE id=$1", g.Account.ID)
	must(t, err)
	g, err = assertion(t, s, f, 13, 0)()
	must(t, err)
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(spare.id), CredentialProof{}))
	expectError(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}), ErrConflict)
	s, err = s.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	must(t, err)
	_, err = assertion(t, s, f, 9, 0)()
	var pending *ChallengeRequired
	if !errors.As(err, &pending) {
		t.Fatalf("expected challenge, got %v", err)
	}
	_, err = s.CompleteLogin(ctx, pending.Challenge, Proof{RecoveryCode: codes.Codes[0]})
	must(t, err)
}

func TestCredentialPasskey(t *testing.T) {
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	s, err = s.WithAPIKeys(keyPolicy())
	must(t, err)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(11 * time.Minute)
	issue := func(g Grant, p CredentialProof) error {
		_, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, p)
		return err
	}
	prove := func() CredentialProof {
		t.Helper()
		opt, err := s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, CreateAPIKey)
		must(t, err)
		challenge, err := s.FinishCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, opt.Browser, f.response(t, opt.Options, 13, 0))
		must(t, err)
		return CredentialProof{Challenge: challenge.Challenge}
	}
	p := prove()
	expectError(t, issue(other, p), ErrUnauthorized)
	_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, p)
	expectError(t, err, ErrUnauthorized)
	_, err = pool.Exec(ctx, "ALTER TABLE api_keys ADD CONSTRAINT refuse_key CHECK(false) NOT VALID")
	must(t, err)
	if err = issue(g, p); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatal("expected write failure", err)
	}
	_, err = pool.Exec(ctx, "ALTER TABLE api_keys DROP CONSTRAINT refuse_key")
	must(t, err)
	ready := make(chan struct{})
	results := make(chan error, 2)
	for range 2 {
		go func() { <-ready; results <- issue(g, p) }()
	}
	close(ready)
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrUnauthorized)
	expectError(t, issue(g, CredentialProof{}), ErrFreshAuthenticationRequired)
	p = prove()
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(5 * time.Minute)
	expectError(t, issue(g, p), ErrUnauthorized)
	_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
	expectError(t, err, ErrFreshAuthenticationRequired)
	auth := CredentialProof{Password: factorPassword}
	pending, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, auth)
	must(t, err)
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), auth))
	_, err = s.FinishRegistration(ctx, g.Token, g.CSRF, rpOrigin, pending.Browser, f.response(t, pending.Options, 77, 0))
	expectError(t, err, ErrUnauthorized)
}

func TestCredentialFactorPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	pending, err := s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
	must(t, err)
	codes := confirmForDeletion(t, s, g)
	spare := f
	spare.id = []byte("replacement")
	_, err = s.FinishRegistration(ctx, g.Token, g.CSRF, rpOrigin, pending.Browser, spare.response(t, pending.Options, 77, 0))
	expectError(t, err, ErrUnauthorized)
	for _, tc := range []struct {
		initialized bool
		flags       byte
	}{{true, 9}, {false, 13}, {true, 13}} {
		_, err = pool.Exec(ctx, "UPDATE passkey_credentials SET uv_initialized=$1", tc.initialized)
		must(t, err)
		start, err := s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, RegisterPasskey)
		must(t, err)
		ch, err := s.FinishCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, start.Browser, f.response(t, start.Options, tc.flags, 0))
		must(t, err)
		p := CredentialProof{Challenge: ch.Challenge}
		_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, p)
		if tc.initialized && tc.flags == 13 {
			must(t, err)
			continue
		}
		expectError(t, err, ErrUnauthorized)
		p.Factor.RecoveryCode = codes.Codes[0]
		codes.Codes = codes.Codes[1:]
		_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, p)
		must(t, err)
		_, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, p)
		expectError(t, err, ErrUnauthorized)
	}
}

func TestRequiredVerification(t *testing.T) {
	ctx := t.Context()
	s, _, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	old, err := s.BeginPasskeyLogin(ctx, rpOrigin)
	must(t, err)
	cfg := rpConfig()
	cfg.RequireUserVerification = true
	s, err = s.WithPasskeys(cfg)
	must(t, err)
	s = deleting(t, s)
	_, err = s.FinishPasskeyLogin(ctx, rpOrigin, old.Browser, f.response(t, old.Options, 9, 1))
	expectError(t, err, ErrUnauthorized)
	check := func(o PasskeyOptions, err error) {
		t.Helper()
		must(t, err)
		if !bytes.Contains(o.Options, []byte(`"userVerification":"required"`)) {
			t.Fatal("missing verification requirement")
		}
	}
	check(s.BeginPasskeyLogin(ctx, rpOrigin))
	check(s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, CreateAPIKey))
	check(s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin))
}

func TestPasskeyCounterReports(t *testing.T) {
	ctx := t.Context()
	pc := database(t).Config()
	pc.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(ctx, pc)
	must(t, err)
	t.Cleanup(pool.Close)
	cfg := config(NewPostgres(pool))
	base, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	g, err := base.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	f := fixture(g.Account.ID)
	f.id = append(f.id, 1)
	reports, notices := 0, 0
	rp := rpConfig()
	rp.CounterRejected = func(request context.Context, account uuid.UUID, id string) {
		reports++
		if request != ctx || account != g.Account.ID || id != encodeID(f.id) {
			t.Error("wrong counter report")
		}
		bounded, cancel := context.WithTimeout(request, 2*time.Second)
		defer cancel()
		var count int
		if err := pool.QueryRow(bounded, "SELECT sign_count FROM passkey_credentials").Scan(&count); err != nil || count != 7 {
			t.Errorf("locked or changed key: count %d, error %v", count, err)
		}
	}
	s, err := base.WithPasskeys(rp)
	must(t, err)
	s = deleting(t, s)
	must(t, enrollKey(t, s, g, f))
	mail := new(mailbox).config(ctx)
	mail.Submit = func(func(context.Context)) bool { notices++; return true }
	s, err = s.WithMail(mail)
	must(t, err)
	for _, count := range []uint32{0, 7} {
		_, err = assertion(t, s, f, 13, count)()
		must(t, err)
	}
	if notices != 2 || reports != 0 {
		t.Fatal("unexpected events on successful login")
	}
	for _, count := range []uint32{7, 6, 0} {
		reports = 0
		grant, err := assertion(t, s, f, 13, count)()
		expectError(t, err, ErrUnauthorized)
		if grant != (Grant{}) || reports != 1 || notices != 2 {
			t.Fatalf("count %d: unexpected grant or events", count)
		}
	}
	reports = 0
	bad := f
	bad.badSignature = true
	_, err = assertion(t, s, bad, 13, 6)()
	expectError(t, err, ErrUnauthorized)
	_, err = assertion(t, s, f, 12, 6)()
	expectError(t, err, ErrUnauthorized)
	expired := assertion(t, s, f, 13, 6)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(11 * time.Minute)
	_, err = expired()
	expectError(t, err, ErrUnauthorized)
	if reports != 0 || notices != 2 {
		t.Fatal("invalid assertions must stay silent")
	}

	for _, tc := range []struct {
		name     string
		lifetime time.Duration
		elapsed  time.Duration
	}{
		{"ceremony expires", time.Hour, 5 * time.Minute},
		{"session expires", time.Minute, time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			login := *s
			login.cfg.Lifetime = tc.lifetime
			finish := assertion(t, &login, f, 13, 6)
			now := cfg.Clock.Now()
			// Consume the ceremony and issue the session at the original time.
			// Only the store sees the deadline pass.
			reads := 0
			login.cfg.Clock = snapshotClock(func() time.Time {
				reads++
				if reads <= 2 {
					return now
				}
				return now.Add(tc.elapsed)
			})
			grant, err := finish()
			expectError(t, err, ErrUnauthorized)
			var count int
			must(t, pool.QueryRow(ctx, "SELECT sign_count FROM passkey_credentials").Scan(&count))
			if grant != (Grant{}) || reports != 0 || notices != 2 || count != 7 {
				t.Fatalf("unexpected grant or events after expiry, count %d", count)
			}
		})
	}

	o, err := s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, RemovePasskey)
	must(t, err)
	proof, err := s.FinishCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, o.Browser, f.response(t, o.Options, 13, 6))
	expectError(t, err, ErrUnauthorized)
	if proof != (CredentialChallenge{}) || reports != 1 {
		t.Fatal("credential proof or missing report")
	}
	o, err = s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
	must(t, err)
	deletion, err := s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, o.Browser, f.response(t, o.Options, 13, 6))
	expectError(t, err, ErrUnauthorized)
	if deletion != (DeletionChallenge{}) || reports != 2 {
		t.Fatal("deletion proof or missing report")
	}
	var clean bool
	must(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM sessions)=3
 AND NOT EXISTS (SELECT FROM totp_challenges)
 AND NOT EXISTS (SELECT FROM deletion_challenges)
 AND NOT EXISTS (SELECT FROM credential_authorizations WHERE stage='challenge')`).Scan(&clean))
	if !clean {
		t.Fatal("unexpected session or challenge")
	}
}

func TestEmailPasskeyCeremony(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := New(config(NewPostgres(nil)))
	must(t, err)
	_, err = s.WithEmailPasskeyFactor()
	expectError(t, err, ErrInvalid)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	s = emailService(t, s, new(mailbox))
	s, err = s.WithEmailPasskeyFactor()
	must(t, err)
	c := Credential{Account: Account{uuid.New(), factorEmail}}
	f := fixture(c.ID)
	var o PasskeyOptions
	raw, err := s.emailOptions(c, rpOrigin, nil, true, nil, &o)
	must(t, err)
	var state emailCeremony
	must(t, json.Unmarshal(raw, &state))
	k, err := s.registrationKey(c, rpOrigin, state.Data, f.response(t, o.Options, 77, 0))
	must(t, err)
	raw, err = s.emailOptions(c, rpOrigin, [][]byte{k.ID}, false, k, &o)
	must(t, err)
	var staged emailCeremony
	must(t, json.Unmarshal(raw, &staged))
	for _, test := range []string{"valid", "omitted", "null", "backup", "unlisted", "empty", "no UV", "other user", "other RP", "bad signature"} {
		t.Run(test, func(t *testing.T) {
			other := f
			data := staged.Data
			flags := byte(13)
			switch test {
			case "backup":
				data.AllowedCredentialIDs = [][]byte{[]byte("another"), k.ID}
				other.handle = nil
			case "unlisted":
				data.AllowedCredentialIDs = [][]byte{[]byte("another")}
			case "omitted":
				other.handle = nil
			case "empty":
				other.handle = []byte{}
			case "no UV":
				flags = 9
			case "other user":
				other.handle = make([]byte, 16)
			case "other RP":
				other.rp = "other.example.org"
			case "bad signature":
				other.badSignature = true
			}
			body := other.ceremonyResponse(t, o.Options, flags, 1, true)
			if test == "null" {
				body = bytes.Replace(body, []byte(`"userHandle":"`+encodeID(f.handle)+`"`), []byte(`"userHandle":null`), 1)
			}
			_, a, err := s.parseAssertion(ctx, rpOrigin, Ceremony{}, data, body, &c)
			if err == nil {
				err = a.Verify(*staged.Staged)
			}
			if test == "valid" || test == "omitted" || test == "null" || test == "backup" {
				must(t, err)
			} else {
				expectError(t, err, ErrUnauthorized)
			}
		})
	}
}

func selectForEmail(t *testing.T, s *Service, g Grant, f authenticatorFixture) RecoveryCodes {
	t.Helper()
	ctx := t.Context()
	o, err := s.BeginEmailPasskeySelection(ctx, g.Token, g.CSRF, rpOrigin, encodeID(f.id))
	must(t, err)
	codes, err := s.FinishEmailPasskeySelection(ctx, g.Token, g.CSRF, rpOrigin, o.Browser, f.ceremonyResponse(t, o.Options, 13, 1, true))
	must(t, err)
	return codes
}

func TestEmailPasskeyPolicy(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	b := new(mailbox)
	legacy := verifiedEmailService(t, s, g, b)
	s, err := legacy.WithEmailPasskeyFactor()
	must(t, err)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	backup := f
	backup.id = []byte("backup")
	must(t, enrollKey(t, s, g, backup))
	snapshot := func(enabled bool, n int) {
		t.Helper()
		m, err := s.AccountSignInMethodsWithEmailPasskeys(ctx, g.Token, 10, "")
		must(t, err)
		if m.EmailPasskeyEnabled != enabled || len(m.EmailPasskeyIDs) != n {
			t.Fatal("unexpected policy")
		}
	}
	snapshot(false, 0)
	_, err = s.BeginEmailPasskeySelection(ctx, g.Token, "", rpOrigin, encodeID(f.id))
	expectError(t, err, ErrForbidden)
	codes := selectForEmail(t, s, g, f)
	if len(codes.Codes) != 10 {
		t.Fatal("missing recovery codes")
	}
	snapshot(true, 1)
	expectError(t, s.DeselectEmailPasskey(ctx, g.Token, g.CSRF, encodeID(f.id)), ErrConflict)
	expectError(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}), ErrConflict)
	must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
	link := b.take(t, EmailSignIn, g.Account.Email)
	_, err = legacy.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	var pending *EmailPasskeyRequired
	if !errors.As(err, &pending) || pending.TOTPRequired {
		t.Fatal("missing email challenge", err)
	}
	o, err := s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	_, _, err = s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, o.Browser, backup.ceremonyResponse(t, o.Options, 13, 2, true), Proof{})
	expectError(t, err, ErrUnauthorized)
	o, err = s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	if more := selectForEmail(t, s, g, backup); len(more.Codes) != 0 {
		t.Fatal("rotated codes on backup")
	}
	snapshot(true, 2)
	_, _, err = s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, o.Browser, f.ceremonyResponse(t, o.Options, 13, 2, true), Proof{})
	expectError(t, err, ErrUnauthorized)
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(backup.id), CredentialProof{}))
	snapshot(true, 1)
	var count int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&count))
	if count != 1 || len(b.messages) != 0 {
		t.Fatal("unexpected session or notice")
	}
	must(t, s.DisableEmailPasskeys(ctx, g.Token, g.CSRF))
	snapshot(false, 0)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(11 * time.Minute)
	_, err = s.BeginEmailPasskeySelection(ctx, g.Token, g.CSRF, rpOrigin, encodeID(f.id))
	expectError(t, err, ErrFreshAuthenticationRequired)
}

func TestEmailPasskeyConcurrentRemoval(t *testing.T) {
	s, _, g, f := passkeySetup(t)
	s, err := verifiedEmailService(t, s, g, new(mailbox)).WithEmailPasskeyFactor()
	must(t, err)
	ctx := t.Context()
	results := make(chan error, 2)
	for _, id := range [][]byte{f.id, []byte("second")} {
		f.id = id
		must(t, enrollKey(t, s, g, f))
		selectForEmail(t, s, g, f)
	}
	for _, id := range [][]byte{fixture(g.Account.ID).id, f.id} {
		go func() {
			results <- s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(id), CredentialProof{})
		}()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrConflict)
	m, err := s.AccountSignInMethodsWithEmailPasskeys(ctx, g.Token, 1, "")
	must(t, err)
	if !m.EmailPasskeyEnabled || len(m.EmailPasskeyIDs) != 1 {
		t.Fatal("lost the final selection")
	}
}

func TestEmailPasskeyRejectedFinishes(t *testing.T) {
	s, _, g, f := passkeySetup(t)
	b := new(mailbox)
	s, err := verifiedEmailService(t, s, g, b).WithEmailPasskeyFactor()
	must(t, err)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	o, err := s.BeginEmailPasskeySelection(ctx, g.Token, g.CSRF, rpOrigin, encodeID(f.id))
	must(t, err)
	selection := f.ceremonyResponse(t, o.Options, 13, 1, true)
	_, err = s.FinishEmailPasskeySelection(ctx, g.Token, "", rpOrigin, o.Browser, selection)
	expectError(t, err, ErrForbidden)
	_, err = s.FinishEmailPasskeySelection(ctx, g.Token, g.CSRF, rpOrigin, o.Browser, selection)
	expectError(t, err, ErrUnauthorized)
	codes := selectForEmail(t, s, g, f)

	pending := func() string {
		t.Helper()
		must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
		_, err := s.ConfirmEmailSignIn(ctx, b.take(t, EmailSignIn, g.Account.Email).Token)
		var required *EmailPasskeyRequired
		if !errors.As(err, &required) {
			t.Fatal("missing email challenge", err)
		}
		return required.Challenge
	}
	f.id = []byte("replacement")
	challenge := pending()
	o, err = s.BeginEmailPasskeyRecovery(ctx, challenge, rpOrigin, codes.Codes[0])
	must(t, err)
	registration := f.response(t, o.Options, 77, 0)
	limited := *s
	limited.cfg.Allow = func(context.Context, string) bool { return false }
	_, err = limited.FinishEmailPasskeyRecovery(ctx, challenge, rpOrigin, o.Browser, registration)
	expectError(t, err, ErrLimited)
	_, err = s.FinishEmailPasskeyRecovery(ctx, challenge, rpOrigin, o.Browser, registration)
	expectError(t, err, ErrUnauthorized)

	challenge = pending()
	o, err = s.BeginEmailPasskeyRecovery(ctx, challenge, rpOrigin, codes.Codes[1])
	must(t, err)
	o, err = s.FinishEmailPasskeyRecovery(ctx, challenge, rpOrigin, o.Browser, f.response(t, o.Options, 77, 0))
	must(t, err)
	assertion := f.ceremonyResponse(t, o.Options, 13, 2, true)
	denied := *s
	denied.cfg.Admit = func(context.Context, Account) bool { return false }
	_, _, err = denied.FinishEmailPasskeyLogin(ctx, challenge, rpOrigin, o.Browser, assertion, Proof{})
	expectError(t, err, ErrForbidden)
	_, _, err = s.FinishEmailPasskeyLogin(ctx, challenge, rpOrigin, o.Browser, assertion, Proof{})
	expectError(t, err, ErrUnauthorized)
	o, err = s.BeginEmailPasskeyLogin(ctx, challenge, rpOrigin)
	must(t, err)
	assertion = f.ceremonyResponse(t, o.Options, 13, 3, true)
	_, _, err = s.FinishEmailPasskeyLogin(ctx, challenge, rpOrigin, o.Browser, assertion, Proof{})
	must(t, err)
}
