// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

func keyPolicy() APIKeyConfig {
	return APIKeyConfig{
		Prefix: "wl_", Create: func(_ context.Context, _ Account, scope string, _ *time.Time) bool {
			return scope == "read" || scope == "write"
		},
		Use: func(_ context.Context, _ Account, k APIKey, channel, permission string) bool {
			return channel == "mcp" && (permission == "read" && (k.Scope == "read" || k.Scope == "write") || permission == "write" && k.Scope == "write")
		},
	}
}

type keyMemory struct {
	Store
	g      Grant
	key    APIKey
	digest [32]byte
}

func (m *keyMemory) Active(_ context.Context, h [32]byte, _ time.Time) (Credential, [32]byte, error) {
	if h != sha256.Sum256([]byte(m.g.Token)) {
		return Credential{}, [32]byte{}, ErrUnauthorized
	}
	return Credential{Account: m.g.Account}, sha256.Sum256([]byte(m.g.CSRF)), nil
}

func (m *keyMemory) SaveAPIKey(_ context.Context, _ Credential, _ [32]byte, _ Clock, k APIKey, h [32]byte, limit int, _ Authorization) error {
	if limit == 1 && m.key.ID != uuid.Nil {
		return ErrConflict
	}
	m.key, m.digest = k, h
	return nil
}

func (m *keyMemory) APIKeys(context.Context, Credential, [32]byte, Clock, uuid.UUID, int32) ([]APIKey, error) {
	if m.key.ID == uuid.Nil {
		return nil, nil
	}
	return []APIKey{m.key}, nil
}

func (m *keyMemory) RemoveAPIKey(_ context.Context, _ Credential, _ [32]byte, _ Clock, id uuid.UUID) error {
	if m.key.ID == id {
		m.key = APIKey{}
	}
	return nil
}

func (m *keyMemory) APIKeyCandidate(_ context.Context, h [32]byte) (Account, APIKey, error) {
	if m.key.ID == uuid.Nil || h != m.digest {
		return Account{}, APIKey{}, ErrUnauthorized
	}
	return m.g.Account, m.key, nil
}

func (m *keyMemory) UseAPIKey(_ context.Context, _ Account, k APIKey, h [32]byte, now time.Time) error {
	if m.key.ID != k.ID || m.digest != h {
		return ErrUnauthorized
	}
	m.key.LastUsedAt = &now
	return nil
}

func keySetup(t *testing.T) (*Service, Grant) {
	t.Helper()
	g := Grant{Account: Account{ID: uuid.New()}, Token: session.New(), CSRF: session.New()}
	base, err := New(config(&keyMemory{g: g}))
	must(t, err)
	cfg := keyPolicy()
	cfg.Limit = 1
	s, err := base.WithAPIKeys(cfg)
	must(t, err)
	return s, g
}

func TestAPIKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, g := keySetup(t)
	off, err := New(s.cfg)
	must(t, err)
	_, err = off.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	expectError(t, err, ErrForbidden)
	cfg := keyPolicy()
	for _, bad := range []APIKeyConfig{{Prefix: "demo", Use: cfg.Use}, {Prefix: "demo", Create: cfg.Create}, {Create: cfg.Create, Use: cfg.Use}, {Prefix: " ", Create: cfg.Create, Use: cfg.Use}, {Prefix: "x", Limit: -1, Create: cfg.Create, Use: cfg.Use}} {
		_, err = off.WithAPIKeys(bad)
		expectError(t, err, ErrInvalid)
	}
	now := s.cfg.Clock.(*clock)
	for _, tc := range []struct {
		name, scope string
		expiry      *time.Time
		want        error
	}{
		{" ", "read", nil, ErrInvalid}, {"demo", "", nil, ErrInvalid}, {"demo", "admin", nil, ErrForbidden}, {"demo", "read", &now.now, ErrInvalid},
	} {
		grant, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, tc.name, tc.scope, tc.expiry, CredentialProof{})
		expectError(t, err, tc.want)
		if grant.Secret() != "" {
			t.Fatal("failed grant")
		}
	}
	expiry := now.now.Add(time.Minute)
	k, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", &expiry, CredentialProof{})
	must(t, err)
	secret := k.Secret()
	b, err := json.Marshal(k)
	must(t, err)
	if !strings.HasPrefix(secret, "wl_") || len(secret) != 46 || strings.Contains(string(b)+fmt.Sprintf("%+v %#v %d", k, k, k), secret) {
		t.Fatal("grant disclosure")
	}
	verify := func(v, ch, perm string, want error) {
		t.Helper()
		p, err := s.VerifyAPIKey(ctx, v, ch, perm)
		if want != nil {
			expectError(t, err, want)
			if strings.Contains(err.Error(), secret) {
				t.Fatal("secret in error")
			}
			return
		}
		must(t, err)
		if p.Account != g.Account || p.KeyID != k.Key.ID || p.Scope != "read" {
			t.Fatal("principal")
		}
	}
	for _, v := range []string{"", secret + "=", secret[3:], "wl_" + strings.Repeat("a", 43)} {
		verify(v, "mcp", "read", ErrUnauthorized)
	}
	verify(secret, "web", "read", ErrUnauthorized)
	verify(secret, "mcp", "write", ErrUnauthorized)
	s.cfg.Admit = func(context.Context, Account) bool { return false }
	verify(secret, "mcp", "read", ErrUnauthorized)
	_, _, err = s.ListAPIKeys(ctx, g.Token, 1, "")
	expectError(t, err, ErrForbidden)
	s.cfg.Admit = func(context.Context, Account) bool { return true }
	verify(secret, "mcp", "read", nil)
	now.now = expiry
	verify(secret, "mcp", "read", ErrUnauthorized)
	keys, _, err := s.ListAPIKeys(ctx, g.Token, 1, "")
	must(t, err)
	if len(keys) != 1 || keys[0].LastUsedAt == nil || !keys[0].ExpiresAt.Equal(expiry) {
		t.Fatal("expired metadata")
	}
	must(t, s.RevokeAPIKey(ctx, g.Token, g.CSRF, k.Key.ID))
	keys, _, err = s.ListAPIKeys(ctx, g.Token, 1, "")
	must(t, err)
	if len(keys) != 0 {
		t.Fatal("revoked key visible")
	}
}

func TestFreshSignIn(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	cfg.FreshAuthMaxAge = -1
	_, err := New(cfg)
	expectError(t, err, ErrInvalid)
	for _, window := range []time.Duration{0, time.Minute} {
		t.Run(window.String(), func(t *testing.T) {
			cfg.FreshAuthMaxAge = window
			base, err := New(cfg)
			must(t, err)
			s, err := base.WithAPIKeys(keyPolicy())
			must(t, err)
			c := cfg.Clock.(*clock)
			at := c.now.Truncate(time.Microsecond)
			c.now = at
			g, err := s.Signup(ctx, "user"+window.String()+"@example.org", factorPassword)
			must(t, err)
			issue := func(p CredentialProof) error {
				_, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, p)
				return err
			}
			if window == 0 {
				window = 10 * time.Minute
			}
			for _, tc := range []struct {
				age  time.Duration
				want error
			}{
				{-time.Nanosecond, ErrFreshAuthenticationRequired}, {0, nil}, {window, nil}, {window + time.Nanosecond, ErrFreshAuthenticationRequired},
			} {
				c.now = at.Add(tc.age)
				err = issue(CredentialProof{})
				if tc.want == nil {
					must(t, err)
				} else {
					expectError(t, err, tc.want)
				}
			}
			must(t, issue(CredentialProof{Password: factorPassword}))
			expectError(t, issue(CredentialProof{}), ErrFreshAuthenticationRequired)
			keys, _, err := s.ListAPIKeys(ctx, g.Token, 10, "")
			must(t, err)
			if len(keys) != 3 {
				t.Fatal("unexpected key count", len(keys))
			}
		})
	}
}
