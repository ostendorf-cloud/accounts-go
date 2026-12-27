// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// APIKeyConfig requires both policies. Zero Limit allows unlimited unrevoked keys.
type APIKeyConfig struct {
	Prefix string
	Limit  int
	Create func(ctx context.Context, account Account, scope string, expiresAt *time.Time) bool
	Use    func(ctx context.Context, account Account, key APIKey, channel, permission string) bool
}

type apiKeyService struct {
	APIKeyConfig
	store APIKeyStore
}

// APIKey contains public metadata. A nil ExpiresAt means no expiry.
type APIKey struct {
	ID                    uuid.UUID
	Name, Scope           string
	CreatedAt, UpdatedAt  time.Time
	LastUsedAt, ExpiresAt *time.Time
}

// APIKeyGrant exposes the bearer only through Secret. Deliver it once.
type APIKeyGrant struct {
	Key    APIKey
	secret string
}

// Secret returns the full prefixed bearer. Never log it.
func (g APIKeyGrant) Secret() string { return g.secret }

// String redacts the grant.
func (APIKeyGrant) String() string { return "[API key]" }

// Format redacts the grant for every formatting verb.
func (g APIKeyGrant) Format(state fmt.State, _ rune) {
	_, _ = state.Write([]byte(g.String()))
}

// APIKeyPrincipal identifies an approved use. It grants no session authority.
type APIKeyPrincipal struct {
	Account Account
	KeyID   uuid.UUID
	Scope   string
}

// WithAPIKeys returns a copy with session-only management and Go verification.
func (s *Service) WithAPIKeys(c APIKeyConfig) (*Service, error) {
	store, ok := s.cfg.Store.(APIKeyStore)
	if !ok || c.Create == nil || c.Use == nil || c.Limit < 0 || c.Prefix == "" || strings.Trim(c.Prefix, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~") != "" {
		return nil, ErrInvalid
	}
	out := *s
	out.keys = &apiKeyService{c, store}
	return &out, nil
}

func keyLabel(v string) bool {
	return utf8.ValidString(v) && strings.TrimSpace(v) != "" && strings.IndexFunc(v, unicode.IsControl) < 0
}

// CreateAPIKey requires an admitted session and CSRF proof. Times use UTC
// and PostgreSQL microsecond precision.
func (s *Service) CreateAPIKey(ctx context.Context, token, csrf, name, scope string, expiry *time.Time, proof CredentialProof) (APIKeyGrant, error) {
	if s.keys == nil {
		return APIKeyGrant{}, ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return APIKeyGrant{}, err
	}
	now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
	if !keyLabel(name) || !keyLabel(scope) {
		return APIKeyGrant{}, ErrInvalid
	}
	var until *time.Time
	if expiry != nil {
		at := expiry.UTC().Truncate(time.Microsecond)
		if !at.After(now) || at.Year() > 9999 {
			return APIKeyGrant{}, ErrInvalid
		}
		until = &at
	}
	if !s.keys.Create(ctx, c.Account, scope, copyTime(until)) {
		return APIKeyGrant{}, ErrForbidden
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return APIKeyGrant{}, err
	}
	id, err := uuid.NewV7()
	if err != nil {
		return APIKeyGrant{}, err
	}
	key := APIKey{ID: id, Name: name, Scope: scope, CreatedAt: now, UpdatedAt: now, ExpiresAt: until}
	secret := s.keys.Prefix + session.New()
	if err = s.keys.store.SaveAPIKey(ctx, c, h, s.cfg.Clock, key, sha256.Sum256([]byte(secret)), s.keys.Limit, a); err != nil {
		return APIKeyGrant{}, factorError(err)
	}
	return APIKeyGrant{key, secret}, nil
}

func copyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// ListAPIKeys lists unrevoked keys, including expired ones. Use an empty
// cursor to start and pass the returned cursor to continue. Limit is 1 to 64.
func (s *Service) ListAPIKeys(ctx context.Context, token string, limit int32, cursor string) ([]APIKey, string, error) {
	if s.keys == nil {
		return nil, "", ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, nil)
	if err != nil {
		return nil, "", err
	}
	var after uuid.UUID
	if cursor != "" {
		after, err = uuid.Parse(cursor)
		if err != nil || after == uuid.Nil || after.String() != cursor {
			return nil, "", ErrInvalid
		}
	}
	if limit < 1 || limit > 64 {
		return nil, "", ErrInvalid
	}
	keys, err := s.keys.store.APIKeys(ctx, c, h, s.cfg.Clock, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	if len(keys) > int(limit) {
		return keys[:limit], keys[limit-1].ID.String(), nil
	}
	return keys, "", nil
}

// RevokeAPIKey silently ignores missing, foreign and previously revoked keys.
func (s *Service) RevokeAPIKey(ctx context.Context, token, csrf string, id uuid.UUID) error {
	if s.keys == nil {
		return ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	if id == uuid.Nil {
		return ErrInvalid
	}
	return s.keys.store.RemoveAPIKey(ctx, c, h, s.cfg.Clock, id)
}

// VerifyAPIKey checks one use. Supply the trusted channel and permission
// from the application route. Never accept those values from the caller.
func (s *Service) VerifyAPIKey(ctx context.Context, bearer, channel, permission string) (APIKeyPrincipal, error) {
	if s.keys == nil || !keyLabel(channel) || !keyLabel(permission) {
		return APIKeyPrincipal{}, ErrUnauthorized
	}
	suffix, ok := strings.CutPrefix(bearer, s.keys.Prefix)
	if _, valid := session.Digest(suffix); !ok || !valid {
		return APIKeyPrincipal{}, ErrUnauthorized
	}
	digest := sha256.Sum256([]byte(bearer))
	a, k, err := s.keys.store.APIKeyCandidate(ctx, digest)
	if err != nil {
		return APIKeyPrincipal{}, err
	}
	if k.ExpiresAt != nil && !s.cfg.Clock.Now().Before(*k.ExpiresAt) || !s.cfg.Admit(ctx, a) || !s.keys.Use(ctx, a, k, channel, permission) {
		return APIKeyPrincipal{}, ErrUnauthorized
	}
	if err = s.keys.store.UseAPIKey(ctx, a, k, digest, s.cfg.Clock.Now().UTC()); err != nil {
		return APIKeyPrincipal{}, err
	}
	return APIKeyPrincipal{a, k.ID, k.Scope}, nil
}
