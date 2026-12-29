// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ostendorf-cloud/accounts-go/internal/sealed"
)

func appleKeys() AppleRevocationConfig {
	return AppleRevocationConfig{CurrentVersion: "current", Key: testKeys().Key}
}

func TestAppleConfig(t *testing.T) {
	t.Parallel()
	base, err := New(config(NewPostgres(nil)))
	must(t, err)
	_, err = base.WithAppleRevocation(appleKeys())
	expectError(t, err, ErrInvalid)
	s, f := testProvider(t, base, appleIssuer)
	for name, c := range map[string]AppleRevocationConfig{
		"missing": {}, "nil": {CurrentVersion: "current"}, "unknown": {CurrentVersion: "other", Key: testKeys().Key},
		"blank": {CurrentVersion: " ", Key: func(string) []byte { return make([]byte, 32) }},
		"short": {CurrentVersion: "current", Key: func(string) []byte { return make([]byte, 31) }},
	} {
		t.Run(name, func(t *testing.T) { _, err := s.WithAppleRevocation(c); expectError(t, err, ErrInvalid) })
	}
	limited := *s
	limited.cfg.Store = struct{ Store }{s.cfg.Store}
	_, err = limited.WithAppleRevocation(appleKeys())
	expectError(t, err, ErrInvalid)
	enabled, err := s.WithAppleRevocation(appleKeys())
	must(t, err)
	token, err := enabled.sealApple(f.config.ClientID, "private subject", "private refresh")
	must(t, err)
	if s.apple != nil || bytes.Contains(token.Ciphertext, []byte("private")) || strings.Contains(fmt.Sprintf("%v %#v %v %#v", token, token, enabled.apple, enabled.apple), "private") {
		t.Fatal("exposed grant")
	}
	for _, change := range []func(*AppleToken){func(v *AppleToken) { v.ClientID += "x" }, func(v *AppleToken) { v.Subject += "x" }, func(v *AppleToken) { v.KeyVersion = "old" }, func(v *AppleToken) { v.Ciphertext = nil }} {
		v := *token
		change(&v)
		if _, err := enabled.revokeApple(t.Context(), v); err == nil {
			t.Fatal("accepted invalid grant")
		}
	}
	wrong := *token
	wrong.ClientID += "x"
	if _, err := sealed.Open(testKeys().Key("current"), token.Ciphertext, wrong.binding()); err == nil {
		t.Fatal("client binding")
	}
	missing := *enabled
	missing.oidc = nil
	for _, worker := range []*Service{s, &missing} {
		if _, err := worker.revokeApple(t.Context(), *token); err == nil {
			t.Fatal("missing configuration")
		}
	}
	enabled.apple.CurrentVersion = "next"
	_, err = enabled.revokeApple(t.Context(), *token)
	must(t, err)
	s.cfg.Clock.(*clock).now = f.clock.Now().Add(180 * 24 * time.Hour)
	if _, err = enabled.revokeApple(t.Context(), *token); err == nil || !slices.Equal(f.revoked, []string{"private refresh"}) {
		t.Fatal("expired credentials or key rotation")
	}
}

type appleQueue struct {
	postgresStore
	requests  []DeletionRequest
	tokens    map[uuid.UUID]AppleToken
	failErase bool
}

func (q *appleQueue) PendingDeletions(context.Context, *DeletionRequest, int32) ([]DeletionRequest, error) {
	return slices.Clone(q.requests), nil
}

func (q *appleQueue) DeletionAppleTokens(_ context.Context, id uuid.UUID) ([]AppleToken, error) {
	if tok, ok := q.tokens[id]; ok {
		return []AppleToken{tok}, nil
	}
	return nil, nil
}

func (q *appleQueue) EraseAppleToken(_ context.Context, id uuid.UUID, t AppleToken) error {
	if q.failErase {
		return errors.New("private storage")
	}
	if q.tokens[id].ID != t.ID {
		return ErrInvalid
	}
	delete(q.tokens, id)
	return nil
}

func (q *appleQueue) CompleteDeletion(_ context.Context, id uuid.UUID, _ time.Time) (string, error) {
	if _, ok := q.tokens[id]; ok {
		return "", ErrInvalid
	}
	q.requests = slices.DeleteFunc(q.requests, func(r DeletionRequest) bool { return r.AccountID == id })
	return "", nil
}

func TestAppleRevocationCancellation(t *testing.T) {
	t.Parallel()
	q := &appleQueue{}
	base, err := New(config(q))
	must(t, err)
	s, f := testProvider(t, base, appleIssuer)
	s, err = s.WithAppleRevocation(appleKeys())
	must(t, err)
	s, err = s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) {
		t.Fatal("cleanup ran after cancellation")
		return false, nil
	}})
	must(t, err)
	id := uuid.New()
	q.requests = []DeletionRequest{{AccountID: id, RequestedAt: f.clock.Now()}}
	token, err := s.sealApple(f.config.ClientID, "subject", "private refresh")
	must(t, err)
	q.tokens = map[uuid.UUID]AppleToken{id: *token}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	f.cancelRevoke = cancel
	if err := s.RunPendingDeletions(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
	if len(f.revoked) != 1 || len(q.requests) != 1 || q.requests[0].AccountID != id || q.tokens[id].ID != token.ID {
		t.Fatal("expected one revocation attempt with request and token still pending")
	}
}

func TestAppleOutage(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		status  int
		failure error
		calls   int
	}{
		{"timeout", 0, context.DeadlineExceeded, 1}, {"network", 0, errors.New("private transport"), 1}, {"busy", 429, nil, 1}, {"offline", 503, nil, 1}, {"invalid", 400, nil, 2}, {"redirect", 302, nil, 2}, {"erase", 200, nil, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			q := &appleQueue{tokens: map[uuid.UUID]AppleToken{}, failErase: tc.status == 200}
			base, err := New(config(q))
			must(t, err)
			s, f := testProvider(t, base, appleIssuer)
			s, err = s.WithAppleRevocation(appleKeys())
			must(t, err)
			cleanups := 0
			s, err = s.WithDeletion(DeletionConfig{Cleanup: func(context.Context, uuid.UUID, time.Time) (bool, error) { cleanups++; return cleanups != 3, nil }})
			must(t, err)
			for _, subject := range []string{"private one", "private two"} {
				id := uuid.New()
				q.requests = append(q.requests, DeletionRequest{AccountID: id, RequestedAt: f.clock.Now()})
				token, err := s.sealApple(f.config.ClientID, subject, "private refresh")
				must(t, err)
				q.tokens[id] = *token
			}
			f.revokeStatus, f.revokeErr = tc.status, tc.failure
			err = s.RunPendingDeletions(ctx)
			if err == nil || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), f.config.ClientSecret) || !strings.Contains(err.Error(), q.requests[0].AccountID.String()) || len(f.revoked) != tc.calls || cleanups != 2 || len(q.tokens) != 2 {
				t.Fatal("failure handling")
			}
			f.revokeStatus, f.revokeErr, q.failErase = 200, nil, false
			must(t, s.RunPendingDeletions(ctx))
			if len(q.tokens) != 0 || len(q.requests) != 1 {
				t.Fatal("deferred cleanup")
			}
			must(t, s.RunPendingDeletions(ctx))
			if len(q.requests) != 0 || len(f.revoked) != tc.calls+2 {
				t.Fatal("unexpected repeat")
			}
		})
	}
}

func appleFlow(t *testing.T, s *Service, f *testIssuer, redirect bool, kind string, g Grant, input *InvitedSignup) (Grant, error) {
	t.Helper()
	ctx := t.Context()
	var id uuid.UUID
	var attempt *uuid.UUID
	if redirect {
		attempt = &id
	}
	var csrf *string
	if kind != "login" {
		csrf = &g.CSRF
	}
	var op CredentialOperation
	switch kind {
	case "link":
		op = LinkOIDC
	case "credential":
		op = ChangePassword
	}
	start, _, err := s.startProvider(ctx, "demo", g.Token, csrf, kind, op, CredentialProof{}, attempt, input)
	must(t, err)
	f.prepare(t, start.URL)
	f.claims["auth_time"] = f.clock.Now().Unix()
	if !redirect {
		return s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
	}
	_, _, err = s.completeOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved", url.Values{})
	must(t, err)
	r, err := s.takeResult(ctx, id, start.Browser, g.Token, g.CSRF)
	must(t, err)
	if r.Phase != "ready" {
		t.Fatal("failed exchange")
	}
	return s.applyIdentity(ctx, r.Attempt, providerResult{Identity: r.Identity, email: r.Email, verified: r.EmailVerified}, r.Attempt.ExpiresAt, r.AppleToken)
}

func TestAppleCapture(t *testing.T) {
	for _, redirect := range []bool{false, true} {
		for _, invited := range []bool{false, true} {
			t.Run(fmt.Sprintf("redirect=%t/invited=%t", redirect, invited), func(t *testing.T) {
				ctx := t.Context()
				base, pool, issuer := invitationSetup(t)
				s, f := testProvider(t, deleting(t, base), appleIssuer)
				s, err := s.WithAppleRevocation(appleKeys())
				must(t, err)
				s, err = s.WithOIDCReturn("/resume")
				must(t, err)
				login := func(raw string) (Grant, error) {
					t.Helper()
					f.refresh = raw
					var input *InvitedSignup
					if invited {
						v := handLink(t, s, issuer, invitationInput(s))
						input = &v
					}
					return appleFlow(t, s, f, redirect, "login", Grant{}, input)
				}
				g, err := login("first")
				must(t, err)
				check := func(want string) {
					t.Helper()
					var token AppleToken
					must(t, pool.QueryRow(ctx, "SELECT client_id,subject,secret_ciphertext FROM apple_refresh_tokens WHERE account_id=$1", g.Account.ID).Scan(&token.ClientID, &token.Subject, &token.Ciphertext))
					raw, err := sealed.Open(testKeys().Key("current"), token.Ciphertext, token.binding())
					must(t, err)
					if string(raw) != want || bytes.Contains(token.Ciphertext, raw) {
						t.Fatal("wrong stored grant")
					}
				}
				check("first")
				_, err = login("replacement")
				must(t, err)
				_, err = login("")
				must(t, err)
				_, err = login(strings.Repeat("x", 4097))
				must(t, err)
				check("replacement")
				f.refresh = "credential"
				_, err = appleFlow(t, s, f, redirect, "credential", g, nil)
				var credential *CredentialChallenge
				if !errors.As(err, &credential) {
					t.Fatal("credential confirmation", err)
				}
				check(f.refresh)
				f.refresh = "deletion"
				_, err = appleFlow(t, s, f, redirect, "deletion", g, nil)
				var proof *DeletionChallenge
				if !errors.As(err, &proof) {
					t.Fatal("deletion proof", err)
				}
				check(f.refresh)
				must(t, s.RunPendingDeletions(ctx))
				if len(f.revoked) != 0 {
					t.Fatal("early revocation")
				}
				must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Challenge: proof.Challenge})))
				if _, err = pool.Exec(ctx, "DELETE FROM accounts WHERE id=$1", g.Account.ID); err == nil {
					t.Fatal("lost token")
				}
				must(t, s.RunPendingDeletions(ctx))
				if !slices.Equal(f.revoked, []string{"deletion"}) {
					t.Fatal("wrong revocation")
				}
			})
		}
	}
}

func TestAppleEligibility(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var refusal error
	base, pool, g, _, b := linkSetup(t, func(context.Context, pgx.Tx, uuid.UUID) error { return refusal })
	s, f := testProvider(t, base, appleIssuer)
	s, err := s.WithAppleRevocation(appleKeys())
	must(t, err)
	s, err = s.WithOIDCReturn("/resume")
	must(t, err)
	f.refresh = "linked"
	_, err = appleFlow(t, s, f, true, "link", g, nil)
	must(t, err)
	must(t, s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{}))
	requestLink(t, s, g, b, passwordProof)
	must(t, s.RunPendingDeletions(ctx))
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
	must(t, s.RunPendingDeletions(ctx))
	link := requestLink(t, s, g, b, passwordProof)
	refusal = DeletionRefusal("last_owner")
	expectError(t, s.ConfirmAccountDeletion(ctx, link.Token), refusal)
	must(t, s.RunPendingDeletions(ctx))
	if len(f.revoked) != 0 {
		t.Fatal("revoked before acceptance")
	}
	refusal = nil
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
	must(t, s.RunPendingDeletions(ctx))
	if !slices.Equal(f.revoked, []string{"linked"}) {
		t.Fatal("unlinked token lost")
	}
	var empty bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE apple_refresh_tokens)").Scan(&empty))
	if !empty {
		t.Fatal("token remains")
	}
}

func TestAppleAbandonment(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, pool, g, _ := passkeySetup(t)
	s, f := testProvider(t, deleting(t, base), appleIssuer)
	s, err := s.WithAppleRevocation(appleKeys())
	must(t, err)
	f.refresh = "linked"
	_, err = appleFlow(t, s, f, false, "link", g, nil)
	must(t, err)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)))
	f.revokeStatus = 503
	c := s.cfg.Clock.(*clock)
	c.now = c.now.Add(7*24*time.Hour - time.Nanosecond)
	if _, err = s.deletion.CompleteDeletion(ctx, g.Account.ID, c.now); err == nil {
		t.Fatal("early erasure")
	}
	if err = s.RunPendingDeletions(ctx); err == nil || errors.Is(err, ErrAppleRevocationAbandoned) {
		t.Fatal("retry window")
	}
	c.now = c.now.Add(time.Nanosecond)
	workers := make(chan error, 2)
	for range 2 {
		go func() { workers <- s.RunPendingDeletions(ctx) }()
	}
	reports := 0
	for range 2 {
		err := <-workers
		if errors.Is(err, ErrAppleRevocationAbandoned) {
			reports++
			if !strings.Contains(err.Error(), g.Account.ID.String()) || strings.Contains(err.Error(), g.Account.Email) {
				t.Fatal("wrong report")
			}
		}
	}
	var empty bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE apple_refresh_tokens) AND NOT EXISTS(TABLE accounts)").Scan(&empty))
	if reports != 1 || !empty || len(f.revoked) < 2 {
		t.Fatal("completion", reports, empty)
	}
	must(t, s.RunPendingDeletions(ctx))
}

func TestAppleOwnership(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, pool, g, _ := passkeySetup(t)
	s, f := testProvider(t, deleting(t, base), appleIssuer)
	s, err := s.WithAppleRevocation(appleKeys())
	must(t, err)
	f.refresh = "former"
	_, err = appleFlow(t, s, f, false, "link", g, nil)
	must(t, err)
	must(t, s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{}))
	f.refresh = "new"
	owner, err := f.login(t, s)
	must(t, err)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)))
	must(t, s.RunPendingDeletions(ctx))
	if len(f.revoked) != 0 {
		t.Fatal("revoked moved token")
	}
	codes := confirmForDeletion(t, s, owner)
	f.refresh = "factor"
	_, err = f.login(t, s)
	var challenge *ChallengeRequired
	if !errors.As(err, &challenge) {
		t.Fatal("missing second factor", err)
	}
	var ciphertext []byte
	must(t, pool.QueryRow(ctx, "SELECT secret_ciphertext FROM apple_refresh_tokens WHERE account_id=$1", owner.Account.ID).Scan(&ciphertext))
	binding := AppleToken{ClientID: f.config.ClientID, Subject: "person"}
	raw, err := sealed.Open(testKeys().Key("current"), ciphertext, binding.binding())
	must(t, err)
	if string(raw) != f.refresh {
		t.Fatal("missing token at challenge")
	}
	_, err = s.CompleteLogin(ctx, challenge.Challenge, Proof{RecoveryCode: codes.Codes[0]})
	must(t, err)
}

func TestAppleRollback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	s, f := testProvider(t, base, appleIssuer)
	s, err = s.WithAppleRevocation(appleKeys())
	must(t, err)
	f.refresh = "incoming"
	f.badSignature = true
	_, err = f.login(t, s)
	expectError(t, err, ErrUnauthorized)
	f.badSignature = false
	s.cfg.Admit = func(context.Context, Account) bool { return false }
	_, err = f.login(t, s)
	expectError(t, err, ErrForbidden)
	s.cfg.Admit = base.cfg.Admit
	s.apple.Key = func(string) []byte { return nil }
	if _, err = f.login(t, s); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatal("missing key")
	}
	s.apple.Key = testKeys().Key
	_, err = pool.Exec(ctx, "ALTER TABLE apple_refresh_tokens ADD CONSTRAINT refuse CHECK (false)")
	must(t, err)
	if _, err = f.login(t, s); err == nil {
		t.Fatal("missing token write")
	}
	var clean bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE accounts) AND NOT EXISTS(TABLE apple_refresh_tokens)").Scan(&clean))
	if !clean {
		t.Fatal("partial signup")
	}
	disabled, other := testProvider(t, base, appleIssuer)
	other.refresh = "ignored"
	_, err = other.login(t, disabled)
	must(t, err)
	google, provider := testProvider(t, s, "https://accounts.google.com")
	provider.refresh = "ignored"
	provider.claims["email"] = "second@example.org"
	_, err = provider.login(t, google)
	must(t, err)
}
