// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

func deleting(t *testing.T, s *Service) *Service {
	t.Helper()
	enabled, err := s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { return true, nil }})
	must(t, err)
	return enabled
}

// accepted takes both results of DeleteAccount where no confirmation applies.
func accepted(outcome DeletionOutcome, err error) error {
	if err == nil && outcome != DeletionAccepted {
		return fmt.Errorf("deletion outcome %q", outcome)
	}
	return err
}

// silent drops mail so that a verified account takes the immediate path.
func silent(s *Service) *Service {
	next := *s
	next.notices = nil
	return &next
}

func rollbackDeletions(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	for range 16 {
		must(t, Rollback(t.Context(), pool))
	}
}

func TestDeletionLifecycle(t *testing.T) {
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	_, err := s.WithDeletion(DeletionConfig{})
	expectError(t, err, ErrInvalid)
	unsupported, err := New(config(struct{ Store }{s.cfg.Store}))
	must(t, err)
	_, err = unsupported.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { return true, nil }})
	expectError(t, err, ErrInvalid)
	keys, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	k, err := keys.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	calls := 0
	cleanup := DeletionConfig{Cleanup: func(c context.Context, id uuid.UUID, at time.Time) (bool, error) {
		calls++
		if c != ctx || id != g.Account.ID || !at.Equal(s.cfg.Clock.Now()) {
			t.Fatal("cleanup input")
		}
		return calls > 1, nil
	}}
	s, err = s.WithDeletion(cleanup)
	must(t, err)
	s, err = s.WithProfiles(selfOnly)
	must(t, err)
	profile, err := s.PutPicture(ctx, g.Token, g.CSRF, "image/png", bytes.NewReader(testPNG(t)))
	must(t, err)
	proof := DeletionProof{Password: factorPassword}
	exec := func(sql string) { t.Helper(); _, err := pool.Exec(ctx, sql); must(t, err) }
	b := new(mailbox)
	s = verifiedEmailService(t, s, g, b)
	must(t, s.RequestEmailSignIn(ctx, factorEmail))
	link := b.take(t, EmailSignIn, factorEmail)
	exec("ALTER TABLE account_deletions ADD CONSTRAINT refuse CHECK (false)")
	if accepted(silent(s).DeleteAccount(ctx, g.Token, g.CSRF, proof)) == nil {
		t.Fatal("accepted without durable request")
	}
	_, err = s.Current(ctx, other.Token)
	must(t, err)
	_, err = keys.VerifyAPIKey(ctx, k.Secret(), "mcp", "read")
	must(t, err)
	exec("ALTER TABLE account_deletions DROP CONSTRAINT refuse")
	must(t, accepted(silent(s).DeleteAccount(ctx, g.Token, g.CSRF, proof)))
	_, err = s.ExportProfile(ctx, g.Account.ID)
	expectError(t, err, ErrUnauthorized)
	_, err = s.profiles.ReadPicture(ctx, g.Account.ID, *profile.PictureVersion)
	expectError(t, err, ErrPictureMissing)
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	must(t, s.RequestEmailSignIn(ctx, factorEmail))
	if len(b.messages) != 0 {
		t.Fatal("sent to deleted account")
	}
	if calls != 0 {
		t.Fatal("premature cleanup")
	}
	for _, token := range []string{g.Token, other.Token} {
		_, err = s.Current(ctx, token)
		expectError(t, err, ErrUnauthorized)
	}
	_, err = keys.VerifyAPIKey(ctx, k.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	expectError(t, accepted(silent(s).DeleteAccount(ctx, g.Token, g.CSRF, proof)), ErrUnauthorized)
	must(t, s.RunPendingDeletions(ctx))
	_, err = s.Signup(ctx, factorEmail, factorPassword)
	expectError(t, err, ErrConflict)
	exec("ALTER TABLE account_deletions ADD CONSTRAINT refuse CHECK (completed_at IS NULL)")
	restarted, err := New(config(NewPostgres(pool)))
	must(t, err)
	restarted, err = restarted.WithDeletion(cleanup)
	must(t, err)
	if restarted.RunPendingDeletions(ctx) == nil {
		t.Fatal("ignored completion failure")
	}
	var intact bool
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM sessions WHERE revoked_at IS NOT NULL)=2 AND EXISTS(TABLE account_profiles) AND EXISTS(TABLE passkey_credentials) AND EXISTS(SELECT FROM api_keys WHERE revoked_at IS NOT NULL)").Scan(&intact))
	if !intact {
		t.Fatal("partial cleanup")
	}
	exec("ALTER TABLE account_deletions DROP CONSTRAINT refuse")
	rollbackDeletions(t, pool)
	var backedUp bool
	must(t, pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM accounts_go_account_deletions_rollback.account_deletions
			WHERE account_id = $1)`, g.Account.ID).Scan(&backedUp))
	if !backedUp {
		t.Fatal("missing account_deletions row in deletion backup")
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	must(t, restarted.RunPendingDeletions(ctx))
	must(t, restarted.RunPendingDeletions(ctx))
	if calls != 3 {
		t.Fatal("unexpected deliveries", calls)
	}
	replacement, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	var retained bool
	must(t, pool.QueryRow(ctx, "SELECT EXISTS(TABLE account_profiles)").Scan(&retained))
	fresh, err := s.Profile(ctx, replacement.Token)
	must(t, err)
	if retained || fresh.PictureVersion != nil || fresh.DisplayName != nil {
		t.Fatal("profile survived cleanup")
	}
	_, err = s.ConfirmEmailSignIn(ctx, link.Token)
	expectError(t, err, ErrInvalid)
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE email_sign_ins)").Scan(&intact))
	if !intact {
		t.Fatal("retained old address")
	}
	if replacement.Account.ID == g.Account.ID {
		t.Fatal("reused old account")
	}
	recipient, err := s.deletion.CompleteDeletion(ctx, g.Account.ID, s.cfg.Clock.Now())
	must(t, err)
	if recipient != "" {
		t.Fatal("repeated completion returned an address")
	}
	_, err = s.Current(ctx, replacement.Token)
	must(t, err)
}

func confirmForDeletion(t *testing.T, s *Service, g Grant) RecoveryCodes {
	t.Helper()
	pending, err := s.BeginTOTP(t.Context(), g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(t.Context(), g.Token, g.CSRF, authenticator(t, pending.URI, s.cfg.Clock.Now()))
	must(t, err)
	return codes
}

func TestDeletionFactors(t *testing.T) {
	ctx := t.Context()
	s, _, g, _ := passkeySetup(t)
	s = deleting(t, s)
	codes := confirmForDeletion(t, s, g)
	login := challengeFor(t, s)
	attempt := func(p DeletionProof) error { return accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, p)) }
	proof := DeletionProof{Password: factorPassword}
	expectError(t, attempt(proof), ErrUnauthorized)
	expectError(t, attempt(DeletionProof{Challenge: login}), ErrUnauthorized)
	used := Proof{RecoveryCode: codes.Codes[0]}
	_, err := s.CompleteLogin(ctx, login, used)
	must(t, err)
	proof.Factor = used
	for i := 1; i <= 5; i++ {
		want := ErrUnauthorized
		if i == 5 {
			want = ErrLimited
		}
		expectError(t, attempt(proof), want)
	}
	proof.Factor.RecoveryCode = codes.Codes[1]
	expectError(t, attempt(proof), ErrLimited)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(15 * time.Minute)
	must(t, attempt(proof))
	must(t, s.RunPendingDeletions(ctx))
}

func TestDeletionPasskey(t *testing.T) {
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	s = deleting(t, s)
	must(t, enrollKey(t, s, g, f))
	confirmForDeletion(t, s, g)
	_, err := pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL")
	must(t, err)
	other, err := assertion(t, s, f, 13, 1)()
	must(t, err)
	begin := func(flags byte, count uint32) DeletionProof {
		t.Helper()
		start, err := s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
		must(t, err)
		body := f.response(t, start.Options, flags, count)
		finish := func() (DeletionChallenge, error) {
			return s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, start.Browser, body)
		}
		challenge, err := finish()
		must(t, err)
		_, err = finish()
		expectError(t, err, ErrUnauthorized)
		return DeletionProof{Challenge: challenge.Challenge}
	}
	start, err := s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
	must(t, err)
	body := f.response(t, start.Options, 9, 2)
	_, err = s.FinishDeletionPasskey(ctx, g.Token, "", rpOrigin, start.Browser, body)
	expectError(t, err, ErrForbidden)
	_, err = s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, start.Browser, body)
	expectError(t, err, ErrUnauthorized)

	first := begin(9, 2)
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, first)), ErrUnauthorized)
	p := begin(13, 3)
	expectError(t, accepted(s.DeleteAccount(ctx, other.Token, other.CSRF, p)), ErrUnauthorized)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(5 * time.Minute)
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, p)), ErrUnauthorized)
	p = begin(13, 4)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, p)))
	must(t, s.RunPendingDeletions(ctx))
}

func TestDeletionOIDC(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	s, f := testProvider(t, deleting(t, base), "https://accounts.google.com")
	g, err := f.login(t, s)
	must(t, err)
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})), ErrUnauthorized)
	now := f.clock.Now().Unix()
	for _, tc := range []struct {
		sub string
		at  int64
	}{{"person", 0}, {"person", now - 1}, {"person", now + 1}, {"different", now}, {"person", now}} {
		start, err := s.StartDeletionOIDC(ctx, "demo", g.Token, g.CSRF)
		must(t, err)
		f.prepare(t, start.URL)
		if f.params.Get("prompt") != "login" || f.params.Get("max_age") != "0" {
			t.Fatal("provider freshness")
		}
		f.claims["sub"] = tc.sub
		if tc.at != 0 {
			f.claims["auth_time"] = tc.at
		}
		finish := func() error {
			_, err := s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
			return err
		}
		err = finish()
		expectError(t, finish(), ErrUnauthorized)
		_, active := s.Current(ctx, g.Token)
		must(t, active)
		if tc.sub != "person" || tc.at != now {
			expectError(t, err, ErrUnauthorized)
			continue
		}
		var proof *DeletionChallenge
		if !errors.As(err, &proof) {
			t.Fatal(err)
		}
		enabled, err := s.WithOIDCReturn("/resume")
		must(t, err)
		var id uuid.UUID
		_, _, err = enabled.startOIDC(ctx, "demo", g.Token, &g.CSRF, "deletion", "", CredentialProof{}, &id)
		must(t, err)
		must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Challenge: proof.Challenge})))
		_, err = s.AccountSignInMethods(ctx, g.Token, 64, "")
		expectError(t, err, ErrUnauthorized)
		must(t, s.RunPendingDeletions(ctx))
		var left bool
		must(t, pool.QueryRow(ctx, "SELECT EXISTS(TABLE oidc_identity_emails) OR EXISTS(TABLE oidc_returns)").Scan(&left))
		if left {
			t.Fatal("identity metadata survived deletion")
		}
	}
	replacement, err := f.login(t, s)
	must(t, err)
	if replacement.Account.ID == g.Account.ID {
		t.Fatal("old identity")
	}
}

func TestDeletionRaces(t *testing.T) {
	for _, operation := range []string{"logout", "change", "reset", "factor", "key", "registration", "delete"} {
		for _, first := range []string{"deletion", "other"} {
			t.Run(operation+"/"+first, func(t *testing.T) {
				ctx := t.Context()
				s, pool, g, f := passkeySetup(t)
				s = deleting(t, s)
				s, err := s.WithAPIKeys(keyPolicy())
				must(t, err)
				b := new(mailbox)
				s, err = s.WithMail(b.config(ctx))
				must(t, err)
				p := DeletionProof{Password: factorPassword}
				var challenge, reset string
				var registration PasskeyOptions
				var body []byte
				if operation == "registration" {
					registration, err = s.BeginRegistration(ctx, g.Token, g.CSRF, rpOrigin, CredentialProof{})
					must(t, err)
					body = f.response(t, registration.Options, 77, 0)
				}
				var factor Proof
				if operation == "factor" {
					codes := confirmForDeletion(t, s, g)
					p.Factor.RecoveryCode = codes.Codes[0]
					factor.RecoveryCode = codes.Codes[1]
					challenge = challengeFor(t, s)
				}
				if operation == "reset" {
					must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
					must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, factorEmail).Token))
					must(t, s.RequestPasswordReset(ctx, factorEmail))
					reset = b.take(t, PasswordReset, factorEmail).Token
				}
				remove := func(s *Service) error { return accepted(silent(s).DeleteAccount(ctx, g.Token, g.CSRF, p)) }
				other := func(s *Service) error {
					switch operation {
					case "logout":
						return s.Logout(ctx, g.Token, g.CSRF)
					case "change":
						return s.ChangePassword(ctx, g.Token, g.CSRF, "replacement phrase", CredentialProof{Password: factorPassword})
					case "reset":
						return s.ResetPassword(ctx, reset, "replacement phrase")
					case "factor":
						_, err := s.CompleteLogin(ctx, challenge, factor)
						return err
					case "registration":
						_, err := s.FinishRegistration(ctx, g.Token, g.CSRF, rpOrigin, registration.Browser, body)
						return err
					case "key":
						_, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
						return err
					default:
						return remove(s)
					}
				}
				winner, delayed := remove, other
				if first == "other" {
					winner, delayed = other, remove
				}
				// Hold one request after the active credential read, before taking locks.
				paused := *s
				ready, resume := make(chan struct{}), make(chan struct{})
				paused.cfg.Admit = func(context.Context, Account) bool { close(ready); <-resume; return true }
				result := make(chan error, 1)
				go func() { result <- delayed(&paused) }()
				select {
				case <-ready:
				case err := <-result:
					t.Fatal("no admission", err)
				}
				err = winner(s)
				close(resume)
				must(t, err)
				err = <-result
				accepted := first == "deletion" || operation == "registration" || operation == "key" || operation == "factor" || operation == "delete"
				switch {
				case first == "deletion" && operation == "logout", first == "other" && (operation == "registration" || operation == "key" || operation == "factor"):
					must(t, err)
				case first == "deletion" && operation == "reset":
					expectError(t, err, ErrInvalid)
				default:
					expectError(t, err, ErrUnauthorized)
				}
				var pending int
				var access bool
				must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM account_deletions), EXISTS(SELECT FROM sessions WHERE revoked_at IS NULL) OR EXISTS(SELECT FROM api_keys WHERE revoked_at IS NULL)").Scan(&pending, &access))
				if access || accepted && pending != 1 || !accepted && pending != 0 {
					t.Fatal("inconsistent access or requests", access, pending)
				}
			})
		}
	}
}

func TestDeletionWorkers(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	s = deleting(t, s)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
	canceled, cancel := context.WithCancel(ctx)
	stop, err := s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { cancel(); return true, nil }})
	must(t, err)
	expectError(t, stop.RunPendingDeletions(canceled), context.Canceled)
	ready := make(chan struct{}, 2)
	resume := make(chan struct{})
	worker, err := s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) {
		ready <- struct{}{}
		<-resume
		return true, nil
	}})
	must(t, err)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- worker.RunPendingDeletions(ctx) }()
	}
	for range 2 {
		select {
		case <-ready:
		case err := <-results:
			t.Fatal("worker missed request", err)
		}
	}
	close(resume)
	must(t, <-results)
	must(t, <-results)
	// Model a backlog with identical timestamps across a page boundary.
	_, err = pool.Exec(ctx, `WITH batch AS (INSERT INTO accounts(id,email,email_key,created_at,updated_at,deleted_at)
 SELECT gen_random_uuid(),i||'@example.org',i||'@example.org',$1,$1,$1 FROM generate_series(1,65) i RETURNING id,deleted_at)
 INSERT INTO account_deletions SELECT id,deleted_at,NULL FROM batch`, s.cfg.Clock.Now())
	must(t, err)
	seen := 0
	failure := errors.New("app cleanup")
	var last uuid.UUID
	worker, err = s.WithDeletion(DeletionConfig{Cleanup: func(_ context.Context, id uuid.UUID, _ time.Time) (bool, error) {
		if id.String() <= last.String() {
			t.Fatal("unordered or repeated request")
		}
		last = id
		seen++
		if seen == 1 {
			return true, failure
		}
		return seen == 65, nil
	}})
	must(t, err)
	expectError(t, worker.RunPendingDeletions(ctx), failure)
	pending, err := s.deletion.PendingDeletions(ctx, nil, 100)
	must(t, err)
	if seen != 65 || len(pending) != 64 {
		t.Fatal(seen, len(pending))
	}
}

func TestDeletionBinding(t *testing.T) {
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	s = deleting(t, s)
	must(t, enrollKey(t, s, g, f))
	second, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	login, err := s.BeginPasskeyLogin(ctx, rpOrigin)
	must(t, err)
	_, err = s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, login.Browser, f.response(t, login.Options, 13, 1))
	expectError(t, err, ErrUnauthorized)
	begin := func() PasskeyOptions {
		t.Helper()
		v, err := s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
		must(t, err)
		return v
	}
	a := begin()
	_, err = s.FinishPasskeyLogin(ctx, rpOrigin, a.Browser, f.response(t, a.Options, 13, 1))
	expectError(t, err, ErrUnauthorized)
	a = begin()
	_, err = s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, a.Browser, f.response(t, begin().Options, 13, 1))
	expectError(t, err, ErrUnauthorized)
	a = begin()
	rollbackDeletions(t, pool)
	var backedUp bool
	must(t, pool.QueryRow(ctx, `
		SELECT EXISTS (SELECT FROM accounts_go_account_deletions_rollback.passkey_ceremonies
			WHERE account_id = $1)`, g.Account.ID).Scan(&backedUp))
	if !backedUp {
		t.Fatal("missing passkey_ceremonies row in deletion backup")
	}
	must(t, Migrate(ctx, pool))
	ch, err := s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, a.Browser, f.response(t, a.Options, 13, 1))
	must(t, err)
	proof := DeletionProof{Challenge: ch.Challenge}
	_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof(proof))
	expectError(t, err, ErrUnauthorized)
	change, err := s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, SetupTOTP)
	must(t, err)
	result, err := s.FinishCredentialPasskey(ctx, g.Token, g.CSRF, rpOrigin, change.Browser, f.response(t, change.Options, 13, 2))
	must(t, err)
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Challenge: result.Challenge})), ErrUnauthorized)
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{})), ErrInvalid)
	expectError(t, accepted(s.DeleteAccount(ctx, second.Token, second.CSRF, proof)), ErrUnauthorized)
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(f.id), CredentialProof{}))
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, proof)), ErrUnauthorized)
	s.cfg.Allow = func(context.Context, string) bool { s.cfg.Clock.(*clock).now = g.ExpiresAt; return true }
	expectError(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})), ErrUnauthorized)
}

func TestDeletionUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := databaseAt(t, 20261227135804)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	g := legacySignup(t, pool, base)
	_, err = pool.Exec(ctx, "CREATE TABLE account_deletions(id int)")
	must(t, err)
	if Migrate(ctx, pool) == nil {
		t.Fatal("adopted existing deletion table")
	}
	_, err = pool.Exec(ctx, "DROP TABLE account_deletions")
	must(t, err)
	must(t, Migrate(ctx, pool))
	must(t, accepted(deleting(t, base).DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
}

func TestInvitationDeletion(t *testing.T) {
	ctx := t.Context()
	base, pool, g := invitationSetup(t)
	s := deleting(t, base)
	member, err := s.Signup(ctx, "member@example.org", factorPassword)
	must(t, err)
	s = verifiedEmailService(t, s, member, new(mailbox))
	v := invitationInput(s)
	shared := handLink(t, s, g, v)
	must(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, shared))
	v.Email = &member.Account.Email
	addressed := handLink(t, s, g, v)
	issued := handLink(t, s, member, invitationInput(s))
	must(t, accepted(silent(s).DeleteAccount(ctx, member.Token, member.CSRF, DeletionProof{Password: factorPassword})))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, issued), ErrInvitationRevoked)
	must(t, s.RunPendingDeletions(ctx))
	for _, input := range []InvitedSignup{issued, addressed} {
		expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, input), ErrInvitationInvalid)
	}
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, shared), ErrInvitationExhausted)
	var erased bool
	must(t, pool.QueryRow(ctx, "SELECT account_id IS NULL FROM invitation_acceptances").Scan(&erased))
	if !erased {
		t.Fatal("retained recipient")
	}
}

func TestInvitationAfterUnverifiedAccountDeletion(t *testing.T) {
	ctx := t.Context()
	base, _, issuer := invitationSetup(t)
	s := deleting(t, base)
	email := "member@example.org"
	v := invitationInput(s)
	v.Email = &email
	addressed := handLink(t, s, issuer, v)

	member, err := s.Signup(ctx, email, factorPassword)
	must(t, err)
	must(t, accepted(silent(s).DeleteAccount(ctx, member.Token, member.CSRF, DeletionProof{Password: factorPassword})))
	must(t, s.RunPendingDeletions(ctx))

	recipient, err := s.Signup(ctx, email, factorPassword)
	must(t, err)
	s = verifiedEmailService(t, s, recipient, new(mailbox))
	must(t, s.AcceptInvitation(ctx, recipient.Token, recipient.CSRF, addressed))
}

func TestScopedInvitationDeletion(t *testing.T) {
	ctx := t.Context()
	base, pool, admin := invitationSetup(t)
	policy := invitationPolicy()
	policy.Scoped = true
	base, err := base.WithInvitations(policy)
	must(t, err)
	s := deleting(t, base)
	issuer, err := s.Signup(ctx, "issuer@example.org", factorPassword)
	must(t, err)
	unscoped := handLink(t, s, issuer, invitationInput(s))
	scope := "team"
	count := int32(3)
	v := invitationInput(s)
	v.Scope, v.MaxUses = &scope, &count
	scoped := handLink(t, s, issuer, v)
	must(t, s.AcceptInvitation(ctx, admin.Token, admin.CSRF, scoped))
	member, err := s.SignupInvited(ctx, "first@example.org", factorPassword, scoped)
	must(t, err)

	must(t, accepted(s.DeleteAccount(ctx, issuer.Token, issuer.CSRF, DeletionProof{Password: factorPassword})))
	expectError(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, unscoped), ErrInvitationRevoked)
	page, err := s.ListScopedInvitations(ctx, admin.Token, scope, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 {
		t.Fatal("deletion request revoked a scoped invitation")
	}

	must(t, s.RunPendingDeletions(ctx))
	expectError(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, unscoped), ErrInvitationInvalid)
	page, err = s.ListScopedInvitations(ctx, admin.Token, scope, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 || page.Items[0].Inviter != v.Inviter || page.Items[0].Uses != 2 {
		t.Fatal("cleanup changed a scoped invitation")
	}
	var cleared bool
	must(t, pool.QueryRow(ctx, "SELECT issuer_id IS NULL AND (SELECT count(*) FROM invitation_acceptances)=2 FROM invitations").Scan(&cleared))
	if !cleared {
		t.Fatal("issuer kept or acceptances lost")
	}
	_, err = s.SignupInvited(ctx, "second@example.org", factorPassword, scoped)
	must(t, err)

	v.MaxUses = nil
	other := handLink(t, s, member, v)
	must(t, accepted(s.DeleteAccount(ctx, member.Token, member.CSRF, DeletionProof{Password: factorPassword})))
	must(t, s.RunPendingDeletions(ctx))
	page, err = s.ListScopedInvitations(ctx, admin.Token, scope, "open", 64, "")
	must(t, err)
	if len(page.Items) != 1 {
		t.Fatal("missing invitation of a deleted issuer")
	}
	must(t, s.RevokeScopedInvitation(ctx, admin.Token, admin.CSRF, scope, page.Items[0].Id))
	expectError(t, s.AcceptInvitation(ctx, admin.Token, admin.CSRF, other), ErrInvitationRevoked)
}

// linkSetup returns a verified account with mail and deletion enabled.
func linkSetup(t *testing.T, check DeletionCheck) (*Service, *pgxpool.Pool, Grant, authenticatorFixture, *mailbox) {
	t.Helper()
	s, pool, g, f := passkeySetup(t)
	b := new(mailbox)
	s = verifiedEmailService(t, s, g, b)
	s, err := s.WithDeletion(DeletionConfig{Check: check, Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { return true, nil }})
	must(t, err)
	return s, pool, g, f, b
}

func requestLink(t *testing.T, s *Service, g Grant, b *mailbox, p DeletionProof) Message {
	t.Helper()
	outcome, err := s.DeleteAccount(t.Context(), g.Token, g.CSRF, p)
	must(t, err)
	if outcome != DeletionPending {
		t.Fatalf("outcome %q", outcome)
	}
	return b.take(t, DeletionConfirmation, g.Account.Email)
}

func checkDeletionState(t *testing.T, s *Service, g Grant, required, pending bool) {
	t.Helper()
	got, err := s.AccountDeletion(t.Context(), g.Token)
	must(t, err)
	if want := (DeletionStatus{EmailConfirmationRequired: required, Pending: pending}); got != want {
		t.Fatalf("status %+v, want %+v", got, want)
	}
}

// checkUntouched proves that nothing of the account was disabled.
func checkUntouched(t *testing.T, s *Service, pool *pgxpool.Pool, grants ...Grant) {
	t.Helper()
	for _, g := range grants {
		_, err := s.Current(t.Context(), g.Token)
		must(t, err)
	}
	var clean bool
	must(t, pool.QueryRow(t.Context(), "SELECT NOT EXISTS(TABLE account_deletions) AND NOT EXISTS(SELECT FROM accounts WHERE deleted_at IS NOT NULL)").Scan(&clean))
	if !clean {
		t.Fatal("account disabled")
	}
}

var passwordProof = DeletionProof{Password: factorPassword}

func TestDeletionLink(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, _, b := linkSetup(t, nil)
	s, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	key, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	other, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	b.take(t, NewSignIn, factorEmail)
	unrelated, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)

	checkDeletionState(t, s, g, true, false)
	first := requestLink(t, s, g, b, passwordProof)
	if first.ExpiresAt.Sub(first.EventTime) != 30*time.Minute {
		t.Fatal("link lifetime")
	}
	checkDeletionState(t, s, other, true, true)
	checkDeletionState(t, s, unrelated, false, false)
	var stored []byte
	must(t, pool.QueryRow(ctx, "SELECT token_hash FROM account_mail_tokens WHERE purpose='deletion' AND account_id=$1", g.Account.ID).Scan(&stored))
	if [32]byte(stored) != sha256.Sum256([]byte(first.Token)) {
		t.Fatal("stored digest")
	}
	want := DeletionPreview{Email: factorEmail, ExpiresAt: first.ExpiresAt}
	for range 3 {
		got, err := s.PreviewAccountDeletion(ctx, first.Token)
		must(t, err)
		if got.Email != want.Email || !got.ExpiresAt.Equal(want.ExpiresAt) {
			t.Fatalf("preview %+v, want %+v", got, want)
		}
	}
	checkUntouched(t, s, pool, g, other)
	_, err = s.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	must(t, err)

	// Every other kind of link stays separate in both directions.
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	reset := b.take(t, PasswordReset, factorEmail)
	unusable := func(token string) {
		t.Helper()
		_, err := s.PreviewAccountDeletion(ctx, token)
		expectError(t, err, ErrInvalid)
		expectError(t, s.ConfirmAccountDeletion(ctx, token), ErrInvalid)
	}
	unusable(reset.Token)
	unusable("invalid")
	expectError(t, s.ConfirmEmail(ctx, first.Token), ErrInvalid)
	expectError(t, s.ResetPassword(ctx, first.Token, factorPassword), ErrInvalid)
	_, err = s.ConfirmEmailSignIn(ctx, first.Token)
	expectError(t, err, ErrInvalid)
	digest := sha256.Sum256([]byte(first.Token))
	c, err := s.cfg.Store.Find(ctx, factorEmail)
	must(t, err)
	expectError(t, s.notices.RedeemMail(ctx, c, digest, DeletionConfirmation, "", s.cfg.Clock), ErrUnauthorized)

	// Any session of the account can withdraw. Another account cannot.
	expectError(t, s.WithdrawAccountDeletion(ctx, other.Token, g.CSRF), ErrForbidden)
	must(t, s.WithdrawAccountDeletion(ctx, unrelated.Token, unrelated.CSRF))
	checkDeletionState(t, s, g, true, true)
	for range 2 {
		must(t, s.WithdrawAccountDeletion(ctx, other.Token, other.CSRF))
	}
	checkDeletionState(t, s, g, true, false)
	unusable(first.Token)

	replaced := requestLink(t, s, g, b, passwordProof)
	link := requestLink(t, s, g, b, passwordProof)
	unusable(replaced.Token)
	must(t, s.Logout(ctx, g.Token, g.CSRF))
	now := s.cfg.Clock.(*clock)
	now.now = link.ExpiresAt
	unusable(link.Token)
	now.now = link.ExpiresAt.Add(-time.Microsecond)

	limited := *s
	limited.cfg.Allow = func(_ context.Context, key string) bool { return key != "deletion" }
	_, err = limited.PreviewAccountDeletion(ctx, link.Token)
	expectError(t, err, ErrLimited)
	expectError(t, limited.ConfirmAccountDeletion(ctx, link.Token), ErrLimited)
	refused := *s
	refused.cfg.Admit = func(context.Context, Account) bool { return false }
	expectError(t, refused.ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)

	// The confirming device has no session.
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
	unusable(link.Token)
	_, err = s.Current(ctx, other.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = s.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	_, err = s.Current(ctx, unrelated.Token)
	must(t, err)
	if len(b.messages) != 0 {
		t.Fatal("notice before erasure")
	}
	must(t, s.RunPendingDeletions(ctx))
	notice := b.take(t, DeletionCompleted, factorEmail)
	if !notice.EventTime.Equal(now.now) {
		t.Fatal("notice time")
	}
	must(t, s.RunPendingDeletions(ctx))
	if len(b.messages) != 0 {
		t.Fatal("repeated notice")
	}
	var clean bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(SELECT FROM accounts WHERE email_key=$1) AND NOT EXISTS(TABLE account_mail_tokens) AND (SELECT count(*) FROM account_deletions WHERE completed_at IS NOT NULL)=1", factorEmail).Scan(&clean))
	if !clean {
		t.Fatal("personal data survived")
	}
}

func TestDeletionFallback(t *testing.T) {
	t.Parallel()
	for _, mail := range []bool{false, true} {
		t.Run(fmt.Sprintf("mail=%t", mail), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, _, g, _ := passkeySetup(t)
			b := new(mailbox)
			if mail {
				// The address stays unverified. Configure in the other order too.
				var err error
				s, err = deleting(t, s).WithMail(b.config(ctx))
				must(t, err)
			} else {
				s = silent(deleting(t, verifiedEmailService(t, s, g, b)))
			}
			checkDeletionState(t, s, g, false, false)
			must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)))
			must(t, s.RunPendingDeletions(ctx))
			if len(b.messages) != 0 {
				t.Fatal("unexpected mail")
			}
		})
	}
	t.Run("provider address", func(t *testing.T) {
		t.Parallel()
		base, err := New(config(NewPostgres(database(t))))
		must(t, err)
		s, f := testProvider(t, base, "https://accounts.google.com")
		s, err = deleting(t, s).WithMail(new(mailbox).config(t.Context()))
		must(t, err)
		g, err := f.login(t, s)
		must(t, err)
		checkDeletionState(t, s, g, false, false)
	})
	t.Run("off", func(t *testing.T) {
		t.Parallel()
		ctx := t.Context()
		s, _, g, _, b := linkSetup(t, nil)
		link := requestLink(t, s, g, b, passwordProof)
		// Without mail an issued link must not work.
		expectError(t, silent(s).ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)
		checkDeletionState(t, silent(s), g, false, false)
		off := *s
		off.deletion = nil
		_, err := off.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
		expectError(t, err, ErrForbidden)
		_, err = off.AccountDeletion(ctx, g.Token)
		expectError(t, err, ErrForbidden)
		_, err = off.PreviewAccountDeletion(ctx, link.Token)
		expectError(t, err, ErrForbidden)
		expectError(t, off.ConfirmAccountDeletion(ctx, link.Token), ErrForbidden)
		expectError(t, off.WithdrawAccountDeletion(ctx, g.Token, g.CSRF), ErrForbidden)
	})
}

func TestDeletionLinkProofs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, f, b := linkSetup(t, nil)
	must(t, enrollKey(t, s, g, f))
	codes := confirmForDeletion(t, s, g)
	refuse := func(p DeletionProof) {
		t.Helper()
		_, err := s.DeleteAccount(ctx, g.Token, g.CSRF, p)
		expectError(t, err, ErrUnauthorized)
		if len(b.messages) != 0 {
			t.Fatal("mail without proof")
		}
		checkDeletionState(t, s, g, true, false)
	}
	refuse(passwordProof)
	full := DeletionProof{Password: factorPassword, Factor: Proof{RecoveryCode: codes.Codes[0]}}
	requestLink(t, s, g, b, full)
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
	refuse(full)
	start, err := s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
	must(t, err)
	challenge, err := s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, start.Browser, f.response(t, start.Options, 13, 1))
	must(t, err)
	link := requestLink(t, s, g, b, DeletionProof{Challenge: challenge.Challenge})
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
	refuse(DeletionProof{Challenge: challenge.Challenge})
	expectError(t, s.ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)
	checkUntouched(t, s, pool, g)
}

func TestDeletionLinkInvalidation(t *testing.T) {
	t.Parallel()
	const next = "replacement phrase"
	address := func(ctx context.Context, t *testing.T, pool *pgxpool.Pool, email string, verified bool) {
		t.Helper()
		_, err := pool.Exec(ctx, "UPDATE accounts SET email=$1,email_key=lower($1),email_verified_at=CASE WHEN $2 THEN email_verified_at END", email, verified)
		must(t, err)
	}
	for name, change := range map[string]func(*testing.T, *Service, *pgxpool.Pool, Grant, *mailbox){
		"password change": func(t *testing.T, s *Service, _ *pgxpool.Pool, g Grant, _ *mailbox) {
			must(t, s.ChangePassword(t.Context(), g.Token, g.CSRF, next, CredentialProof(passwordProof)))
		},
		"password reset": func(t *testing.T, s *Service, _ *pgxpool.Pool, _ Grant, b *mailbox) {
			must(t, s.RequestPasswordReset(t.Context(), factorEmail))
			must(t, s.ResetPassword(t.Context(), b.take(t, PasswordReset, factorEmail).Token, next))
		},
		"other address": func(t *testing.T, _ *Service, pool *pgxpool.Pool, _ Grant, _ *mailbox) {
			address(t.Context(), t, pool, "changed@example.org", true)
		},
		"unverified address": func(t *testing.T, _ *Service, pool *pgxpool.Pool, _ Grant, _ *mailbox) {
			address(t.Context(), t, pool, factorEmail, false)
		},
		"address changed back": func(t *testing.T, s *Service, pool *pgxpool.Pool, g Grant, b *mailbox) {
			ctx := t.Context()
			address(ctx, t, pool, "changed@example.org", false)
			address(ctx, t, pool, factorEmail, false)
			must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
			must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, factorEmail).Token))
			checkDeletionState(t, s, g, true, false)
		},
		"address changed back by invitation": func(t *testing.T, s *Service, pool *pgxpool.Pool, g Grant, b *mailbox) {
			ctx := t.Context()
			_, err := pool.Exec(ctx, "CREATE TABLE grants(id uuid PRIMARY KEY,invitation_id uuid,account_id uuid,payload json)")
			must(t, err)
			s, err = s.WithInvitations(invitationPolicy())
			must(t, err)
			address(ctx, t, pool, "changed@example.org", false)
			address(ctx, t, pool, factorEmail, false)
			v := invitationInput(s)
			email := factorEmail
			v.Delivery, v.Email = "mail", &email
			_, err = s.CreateInvitation(ctx, g.Token, g.CSRF, v)
			must(t, err)
			must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, InvitedSignup{Token: b.take(t, InvitationMail, factorEmail).Token}))
			checkDeletionState(t, s, g, true, false)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, pool, g, _, b := linkSetup(t, nil)
			link := requestLink(t, s, g, b, passwordProof)
			change(t, s, pool, g, b)
			_, err := s.PreviewAccountDeletion(ctx, link.Token)
			expectError(t, err, ErrInvalid)
			expectError(t, s.ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)
			checkUntouched(t, s, pool)
		})
	}
}

func TestDeletionLinkDelivery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, _, b := linkSetup(t, nil)
	full := b.config(ctx)
	full.Submit = func(func(context.Context)) bool { return false }
	busy, err := s.WithMail(full)
	must(t, err)
	outcome, err := busy.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
	expectError(t, err, ErrLimited)
	if outcome != "" {
		t.Fatal("outcome of a rejected link", outcome)
	}
	checkDeletionState(t, s, g, true, false)

	b.send = func(Message) error { return context.DeadlineExceeded }
	failed := requestLink(t, s, g, b, passwordProof)
	expectError(t, s.ConfirmAccountDeletion(ctx, failed.Token), ErrInvalid)
	checkDeletionState(t, s, g, true, false)

	// An older job that fails late must keep the replacement.
	b.send = func(Message) error {
		b.send = nil
		_, err := s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
		must(t, err)
		return context.DeadlineExceeded
	}
	_, err = s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
	must(t, err)
	if len(b.messages) != 2 {
		t.Fatal("missing replacement", len(b.messages))
	}
	expectError(t, s.ConfirmAccountDeletion(ctx, b.messages[0].Token), ErrInvalid)
	checkUntouched(t, s, pool, g)
	must(t, s.ConfirmAccountDeletion(ctx, b.messages[1].Token))
}

func TestDeletionCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	broken := errors.New("policy unavailable")
	var answer error
	s, pool, g, _, b := linkSetup(t, func(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
		// A refusal must also undo what the check wrote.
		if _, err := tx.Exec(ctx, "INSERT INTO checks VALUES($1)", id); err != nil {
			return err
		}
		return answer
	})
	_, err := pool.Exec(ctx, "CREATE TABLE checks(account_id uuid)")
	must(t, err)
	link := requestLink(t, s, g, b, passwordProof)
	checks := func(want int) {
		t.Helper()
		var n int
		must(t, pool.QueryRow(ctx, "SELECT count(*) FROM checks WHERE account_id=$1", g.Account.ID).Scan(&n))
		if n != want {
			t.Fatalf("%d committed checks, want %d", n, want)
		}
	}
	checks(1)
	ask := func(s *Service) error {
		_, err := s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
		return err
	}
	for name, attempt := range map[string]func() error{
		"request":  func() error { return ask(s) },
		"fallback": func() error { return ask(silent(s)) },
		"confirm":  func() error { return s.ConfirmAccountDeletion(ctx, link.Token) },
	} {
		for _, answer = range []error{DeletionRefusal("last_owner"), fmt.Errorf("wrapped: %w", DeletionRefusal("last_owner")), broken, DeletionRefusal("Not safe")} {
			err := attempt()
			var refusal DeletionRefusal
			switch {
			case errors.Is(answer, broken):
				expectError(t, err, broken)
			case errors.Is(answer, DeletionRefusal("last_owner")):
				if !errors.As(err, &refusal) || refusal != "last_owner" {
					t.Fatalf("%s: got %v", name, err)
				}
			case err == nil || errors.As(err, &refusal):
				t.Fatalf("%s: passed on an invalid reason: %v", name, err)
			}
			checks(1)
			if len(b.messages) != 0 {
				t.Fatal("mail after refusal", name)
			}
			checkUntouched(t, s, pool, g)
			_, err = s.PreviewAccountDeletion(ctx, link.Token)
			must(t, err)
		}
	}
	answer = nil
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
	checks(2)
}

// A check can outlast the proof or the link it runs for.
func TestDeletionExpiryDuringCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var advance func()
	s, pool, g, _, b := linkSetup(t, func(context.Context, pgx.Tx, uuid.UUID) error { advance(); return nil })
	now := s.cfg.Clock.(*clock)
	start := now.now
	advance = func() {}
	link := requestLink(t, s, g, b, passwordProof)
	advance = func() { now.now = link.ExpiresAt }
	expectError(t, s.ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)
	now.now = start
	advance = func() { now.now = g.ExpiresAt }
	_, err := s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
	expectError(t, err, ErrUnauthorized)
	now.now = start
	checkUntouched(t, s, pool, g)
	advance = func() {}
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
}

func TestDeletionNotice(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, _, b := linkSetup(t, nil)
	link := requestLink(t, s, g, b, passwordProof)
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
	failure := errors.New("app cleanup")
	for _, tc := range []struct {
		complete bool
		err      error
	}{{false, nil}, {true, failure}} {
		worker, err := s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { return tc.complete, tc.err }})
		must(t, err)
		expectError(t, worker.RunPendingDeletions(ctx), tc.err)
	}
	_, err := pool.Exec(ctx, "ALTER TABLE account_deletions ADD CONSTRAINT refuse CHECK (completed_at IS NULL)")
	must(t, err)
	if s.RunPendingDeletions(ctx) == nil {
		t.Fatal("ignored completion failure")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE account_deletions DROP CONSTRAINT refuse")
	must(t, err)
	if len(b.messages) != 0 {
		t.Fatal("premature notice")
	}
	// Both workers finish cleanup. Only the one that erases may notify.
	ready, resume := make(chan struct{}, 2), make(chan struct{})
	worker, err := s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) {
		ready <- struct{}{}
		<-resume
		return true, nil
	}})
	must(t, err)
	b.send = func(Message) error {
		var erased bool
		err := pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE accounts)").Scan(&erased)
		if err != nil || !erased {
			t.Error("notice before commit", err)
		}
		return context.DeadlineExceeded
	}
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- worker.RunPendingDeletions(ctx) }()
	}
	for range 2 {
		select {
		case <-ready:
		case err := <-results:
			t.Fatal("worker missed request", err)
		}
	}
	close(resume)
	must(t, <-results)
	must(t, <-results)
	b.take(t, DeletionCompleted, factorEmail)
	must(t, s.RunPendingDeletions(ctx))
	if len(b.messages) != 0 {
		t.Fatal("notice after completion")
	}
}

func TestOperatorDeletion(t *testing.T) {
	ctx := t.Context()
	refuse := true
	s, _, g, _, b := linkSetup(t, func(context.Context, pgx.Tx, uuid.UUID) error {
		if refuse {
			return DeletionRefusal("last_owner")
		}
		return nil
	})
	s, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	k, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	expectError(t, s.DeleteAccountAsOperator(ctx, uuid.Nil), ErrInvalid)
	expectError(t, s.DeleteAccountAsOperator(ctx, uuid.New()), ErrUnauthorized)
	expectError(t, s.DeleteAccountAsOperator(ctx, g.Account.ID), DeletionRefusal("last_owner"))
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	refuse = false
	blocked := *s
	blocked.cfg.Admit = func(context.Context, Account) bool { return false }
	must(t, blocked.DeleteAccountAsOperator(ctx, g.Account.ID))
	must(t, s.DeleteAccountAsOperator(ctx, g.Account.ID))
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = s.VerifyAPIKey(ctx, k.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	must(t, s.RunPendingDeletions(ctx))
	b.take(t, DeletionCompleted, g.Account.Email)
	must(t, s.DeleteAccountAsOperator(ctx, g.Account.ID))
}

func TestOperatorConfirmationRace(t *testing.T) {
	ctx := t.Context()
	s, pool, g, _, b := linkSetup(t, nil)
	msg := requestLink(t, s, g, b, DeletionProof{Password: factorPassword})
	result := make(chan error, 1)
	go func() { result <- silent(s).DeleteAccountAsOperator(ctx, g.Account.ID) }()
	if err := s.ConfirmAccountDeletion(ctx, msg.Token); err != nil && !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	must(t, <-result)
	var n int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM account_deletions").Scan(&n))
	if n != 1 {
		t.Fatal(n)
	}
}

func TestEmailPasskeyErasure(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	b := new(mailbox)
	s, err := verifiedEmailService(t, s, g, b).WithEmailPasskeyFactor()
	must(t, err)
	ctx := t.Context()
	must(t, enrollKey(t, s, g, f))
	selectForEmail(t, s, g, f)
	pending := emailPending(t, s, b, g)
	_, err = s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	s = deleting(t, silent(s))
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
	must(t, s.RunPendingDeletions(ctx))
	var cleared bool
	must(t, pool.QueryRow(ctx, `SELECT NOT EXISTS(TABLE email_passkey_challenges) AND NOT EXISTS(TABLE email_passkey_policies)
 AND NOT EXISTS(TABLE email_passkey_selections) AND NOT EXISTS(TABLE email_passkey_codes) AND NOT EXISTS(TABLE passkey_credentials)`).Scan(&cleared))
	if !cleared {
		t.Fatal("retained email passkey state")
	}
}

// deletionStub answers one session without a database and records intents.
type deletionStub struct {
	Store
	DeletionStore
	MailStore
	credential Credential
	csrf       [32]byte
	confirm    bool
	intents    *[]DeletionIntent
}

func (d deletionStub) Active(context.Context, [32]byte, time.Time) (Credential, [32]byte, error) {
	return d.credential, d.csrf, nil
}

func (d deletionStub) RequestDeletion(_ context.Context, _ Credential, _ [32]byte, _ Clock, v DeletionIntent) (bool, error) {
	*d.intents = append(*d.intents, v)
	return d.confirm, nil
}

type recentStub struct{ deletionStub }

func (recentStub) SupportsRecentDeletion() {}

func newDeletionStub(hash *string) (deletionStub, Grant) {
	g := Grant{Account: Account{uuid.New(), "Reader@example.org"}, Token: session.New(), CSRF: session.New()}
	csrf, _ := session.Digest(g.CSRF)
	return deletionStub{credential: Credential{g.Account, factorEmail, hash}, csrf: csrf, confirm: true, intents: new([]DeletionIntent)}, g
}

func stubService(t *testing.T, store Store, b *mailbox) *Service {
	t.Helper()
	s, err := New(config(store))
	must(t, err)
	s, err = s.WithMail(b.config(t.Context()))
	must(t, err)
	return deleting(t, s)
}

func TestRecentDeletionService(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	b := new(mailbox)
	stub, g := newDeletionStub(nil)
	s := stubService(t, recentStub{stub}, b)
	s.cfg.FreshAuthMaxAge = 3 * time.Minute
	s.emailLinks = struct{ EmailSignInStore }{}
	var charged []string
	s.cfg.Allow = func(_ context.Context, key string) bool { charged = append(charged, key); return true }
	required := true
	outcome, err := s.deleteAccount(ctx, g.Token, g.CSRF, DeletionProof{}, &required)
	must(t, err)
	link := b.take(t, DeletionConfirmation, g.Account.Email)
	if outcome != DeletionPending || len(charged) != 1 || charged[0] != factorEmail {
		t.Fatal("outcome or rate limit", outcome, charged)
	}
	if len(*stub.intents) != 1 {
		t.Fatal("unexpected requests", len(*stub.intents))
	}
	v := (*stub.intents)[0]
	digest := sha256.Sum256([]byte(link.Token))
	if v.Password || v.Challenge != nil || v.Factor != nil || v.MaxAge != 3*time.Minute || v.FirstFactors.EmailSignIn || !v.FirstFactors.Password || v.ExpectedEmailConfirmationRequired != &required || v.Link == nil || v.Link.Digest != digest {
		t.Fatalf("intent %+v", v)
	}

	refuse := func(s *Service, want error, requests int) {
		t.Helper()
		*stub.intents = nil
		outcome, err := s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{})
		expectError(t, err, want)
		if outcome != "" || len(b.messages) != 0 || len(*stub.intents) != requests {
			t.Fatal("effects of a refused request", outcome, len(b.messages), len(*stub.intents))
		}
	}
	limited := *s
	limited.cfg.Allow = func(context.Context, string) bool { return false }
	refuse(&limited, ErrLimited, 0)
	stub.confirm = false
	refuse(stubService(t, recentStub{stub}, b), ErrInvalid, 1)
	stub.confirm = true
	refuse(stubService(t, stub, b), ErrInvalid, 0)
	wrapper := struct {
		Store
		DeletionStore
		MailStore
	}{recentStub{stub}, recentStub{stub}, recentStub{stub}}
	refuse(stubService(t, wrapper, b), ErrInvalid, 0)

	// Explicit proof still works with a store that lacks the marker.
	hash := password.Hash(factorPassword)
	*stub.intents = nil
	stub.credential.PasswordHash = &hash
	requestLink(t, stubService(t, stub, b), g, b, passwordProof)
	if v := (*stub.intents)[0]; !v.Password || v.MaxAge != 0 || v.FirstFactors.Issuers != nil {
		t.Fatalf("explicit intent %+v", v)
	}
}

func TestDeletionIntentProof(t *testing.T) {
	t.Parallel()
	store := NewPostgres(nil).(DeletionStore)
	challenge := new([32]byte)
	verify := func(SealedFactor, int64, time.Time) (int64, *[32]byte, error) { return 0, nil, nil }
	for name, v := range map[string]DeletionIntent{
		"zero":                   {},
		"factor alone":           {Factor: verify},
		"negative age":           {MaxAge: -time.Minute},
		"password, negative age": {Password: true, MaxAge: -time.Minute},
		"password and challenge": {Password: true, Challenge: challenge},
		"password and recent":    {Password: true, MaxAge: time.Minute},
		"challenge and recent":   {Challenge: challenge, MaxAge: time.Minute},
		"recent with factor":     {MaxAge: time.Minute, Factor: verify},
	} {
		confirm, err := store.RequestDeletion(t.Context(), Credential{}, [32]byte{}, &clock{}, v)
		if confirm || !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: confirm=%t err=%v", name, confirm, err)
		}
	}
}

// signInRecent completes the sign-in of a passwordless account. Pass no code
// unless the account has an authenticator.
func signInRecent(t *testing.T, s *Service, b *mailbox, organization bool, code string) Grant {
	t.Helper()
	ctx := t.Context()
	var g Grant
	var err error
	if organization {
		g, err = s.SignInVerifiedIdentity(ctx, VerifiedIdentity{Identity: Identity{"https://login.example.org", "person"}, Email: factorEmail})
	} else {
		must(t, s.RequestEmailSignIn(ctx, factorEmail))
		g, err = s.ConfirmEmailSignIn(ctx, b.take(t, EmailSignIn, factorEmail).Token)
	}
	if code != "" {
		var required *ChallengeRequired
		if !errors.As(err, &required) {
			t.Fatal("expected second factor", err)
		}
		g, err = s.CompleteLogin(ctx, required.Challenge, Proof{RecoveryCode: code})
	}
	must(t, err)
	// Drop the sign-in notice of a returning person.
	b.messages = nil
	return g
}

// recentSetup returns a freshly signed-in account that has no password, passkey
// or operator provider. Its address is verified.
func recentSetup(t *testing.T, organization bool, check DeletionCheck) (*Service, *pgxpool.Pool, Grant, *mailbox) {
	t.Helper()
	ctx := t.Context()
	pool := database(t)
	b := new(mailbox)
	s, err := NewWithTOTP(config(NewPostgres(pool)), testKeys())
	must(t, err)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	s, err = emailService(t, s, b).WithDeletion(DeletionConfig{Check: check, Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { return true, nil }})
	must(t, err)
	g := signInRecent(t, s, b, organization, "")
	if organization {
		must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
		must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, factorEmail).Token))
	}
	return s, pool, g, b
}

// refuseRecent expects a refusal that leaves no link, mail or disabled account.
func refuseRecent(t *testing.T, s *Service, pool *pgxpool.Pool, g Grant, b *mailbox, expected *bool, want error) {
	t.Helper()
	outcome, err := s.deleteAccount(t.Context(), g.Token, g.CSRF, DeletionProof{}, expected)
	expectError(t, err, want)
	if outcome != "" || len(b.messages) != 0 {
		t.Fatal("outcome or mail after refusal", outcome, len(b.messages))
	}
	var linked bool
	must(t, pool.QueryRow(t.Context(), "SELECT EXISTS(SELECT FROM account_mail_tokens WHERE purpose='deletion')").Scan(&linked))
	if linked {
		t.Fatal("link after refusal")
	}
	checkUntouched(t, s, pool)
}

func TestRecentDeletion(t *testing.T) {
	t.Parallel()
	for _, organization := range []bool{false, true} {
		for _, factor := range []bool{false, true} {
			t.Run(fmt.Sprintf("organization=%t/totp=%t", organization, factor), func(t *testing.T) {
				t.Parallel()
				ctx := t.Context()
				s, pool, g, b := recentSetup(t, organization, nil)
				if factor {
					codes := confirmForDeletion(t, s, g)
					// A new authenticator ends the freshness of the kept session.
					refuseRecent(t, s, pool, g, b, nil, ErrFreshAuthenticationRequired)
					now := s.cfg.Clock.(*clock)
					now.now = now.now.Add(time.Minute)
					g = signInRecent(t, s, b, organization, codes.Codes[0])
				}
				checkDeletionState(t, s, g, true, false)
				first := requestLink(t, s, g, b, DeletionProof{})
				if first.ExpiresAt.Sub(first.EventTime) != 30*time.Minute {
					t.Fatal("link lifetime")
				}
				checkDeletionState(t, s, g, true, true)
				checkUntouched(t, s, pool, g)
				must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
				checkDeletionState(t, s, g, true, false)
				replaced := requestLink(t, s, g, b, DeletionProof{})
				link := requestLink(t, s, g, b, DeletionProof{})
				for _, old := range []Message{first, replaced} {
					expectError(t, s.ConfirmAccountDeletion(ctx, old.Token), ErrInvalid)
				}
				checkUntouched(t, s, pool, g)
				must(t, s.ConfirmAccountDeletion(ctx, link.Token))
				_, err := s.Current(ctx, g.Token)
				expectError(t, err, ErrUnauthorized)
				must(t, s.RunPendingDeletions(ctx))
				b.take(t, DeletionCompleted, factorEmail)
			})
		}
	}
}

func TestRecentDeletionDelivery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, b := recentSetup(t, false, nil)
	full := b.config(ctx)
	full.Submit = func(func(context.Context)) bool { return false }
	busy, err := s.WithMail(full)
	must(t, err)
	refuseRecent(t, busy, pool, g, b, nil, ErrLimited)
	b.send = func(Message) error { return context.DeadlineExceeded }
	failed := requestLink(t, s, g, b, DeletionProof{})
	expectError(t, s.ConfirmAccountDeletion(ctx, failed.Token), ErrInvalid)
	checkDeletionState(t, s, g, true, false)
	checkUntouched(t, s, pool, g)
}

func TestRecentDeletionFreshness(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, b := recentSetup(t, false, nil)
	s.cfg.FreshAuthMaxAge = 3 * time.Minute
	now := s.cfg.Clock.(*clock)
	start := now.now
	now.now = start.Add(3 * time.Minute)
	requestLink(t, s, g, b, DeletionProof{})
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
	now.now = now.now.Add(time.Microsecond)
	refuseRecent(t, s, pool, g, b, nil, ErrFreshAuthenticationRequired)

	// The session passes the first lookup and expires before the account lock.
	late := *s
	late.cfg.Allow = func(context.Context, string) bool { now.now = g.ExpiresAt; return true }
	refuseRecent(t, &late, pool, g, b, nil, ErrUnauthorized)

	now.now = start.Add(time.Minute)
	for name, stmt := range map[string]string{
		"expired": "UPDATE credential_authorizations SET created_at=$1::timestamptz-interval '1 minute',expires_at=$1 WHERE stage='session'",
		"future":  "UPDATE credential_authorizations SET created_at=$1::timestamptz+interval '1 second',expires_at=$1::timestamptz+interval '1 minute' WHERE stage='session'",
	} {
		t.Log(name)
		_, err := pool.Exec(ctx, stmt, now.now)
		must(t, err)
		refuseRecent(t, s, pool, g, b, nil, ErrFreshAuthenticationRequired)
	}
	_, err := pool.Exec(ctx, "DELETE FROM credential_authorizations")
	must(t, err)
	refuseRecent(t, s, pool, g, b, nil, ErrFreshAuthenticationRequired)
	checkUntouched(t, s, pool, g)
}

func TestRecentDeletionCheck(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var check func() error
	s, pool, g, b := recentSetup(t, false, func(context.Context, pgx.Tx, uuid.UUID) error { return check() })
	now := s.cfg.Clock.(*clock)
	start := now.now
	check = func() error { return DeletionRefusal("last_owner") }
	refuseRecent(t, s, pool, g, b, nil, DeletionRefusal("last_owner"))
	// The check can wait until the sign-in is stale or the session has ended.
	for _, tc := range []struct {
		at   time.Time
		want error
	}{{start.Add(10*time.Minute + time.Microsecond), ErrFreshAuthenticationRequired}, {g.ExpiresAt, ErrUnauthorized}} {
		check = func() error { now.now = tc.at; return nil }
		refuseRecent(t, s, pool, g, b, nil, tc.want)
		now.now = start
	}
	check = func() error { now.now = start.Add(10 * time.Minute); return nil }
	requestLink(t, s, g, b, DeletionProof{})
	checkUntouched(t, s, pool, g)
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
}

func TestRecentDeletionCredentials(t *testing.T) {
	t.Parallel()
	t.Run("password", func(t *testing.T) {
		t.Parallel()
		s, pool, g, _, b := linkSetup(t, nil)
		refuseRecent(t, s, pool, g, b, nil, ErrInvalid)
		off, err := s.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
		must(t, err)
		refuseRecent(t, off, pool, g, b, nil, ErrInvalid)
		// A stale sign-in must not suggest that signing in again would help.
		now := s.cfg.Clock.(*clock)
		now.now = now.now.Add(11 * time.Minute)
		refuseRecent(t, s, pool, g, b, nil, ErrInvalid)
	})
	t.Run("passkey", func(t *testing.T) {
		t.Parallel()
		s, pool, g, b := recentSetup(t, false, nil)
		must(t, enrollKey(t, s, g, fixture(g.Account.ID)))
		refuseRecent(t, s, pool, g, b, nil, ErrInvalid)
		off := *s
		off.passkeys = nil
		requestLink(t, &off, g, b, DeletionProof{})
	})
	for _, organization := range []bool{false, true} {
		t.Run(fmt.Sprintf("provider/organization=%t", organization), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, pool, g, b := recentSetup(t, organization, nil)
			operated, _ := testProvider(t, s, googleIssuer)
			requestLink(t, operated, g, b, DeletionProof{})
			must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
			must(t, s.AttachOIDCIdentity(ctx, g.Account.ID, Identity{googleIssuer, "person"}, factorEmail))
			refuseRecent(t, operated, pool, g, b, nil, ErrInvalid)
			// Without operator login nobody can prove the linked identity.
			requestLink(t, s, g, b, DeletionProof{})
		})
	}
}

func TestRecentDeletionMail(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, b := recentSetup(t, true, nil)
	yes, no := true, false
	refuseRecent(t, s, pool, g, b, &no, ErrConflict)
	off := silent(s)
	refuseRecent(t, off, pool, g, b, &yes, ErrConflict)
	refuseRecent(t, off, pool, g, b, &no, ErrInvalid)
	refuseRecent(t, off, pool, g, b, nil, ErrInvalid)
	_, err := pool.Exec(ctx, "UPDATE accounts SET email_verified_at=NULL")
	must(t, err)
	refuseRecent(t, s, pool, g, b, &yes, ErrConflict)
	refuseRecent(t, s, pool, g, b, &no, ErrInvalid)
	refuseRecent(t, s, pool, g, b, nil, ErrInvalid)
	checkUntouched(t, s, pool, g)
}
