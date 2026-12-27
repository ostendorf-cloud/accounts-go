// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/subtle"
	"errors"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Clock supplies the time for session creation and authorization.
type Clock interface{ Now() time.Time }

// Config requires both policies. Admit receives a proposed account at signup
// and the stored identity thereafter. Allow charges a password attempt against
// the normalized email key before expensive work. Passkey login charges
// "passkey" at begin and finish. OIDC charges "oidc" at start and callback.
// Mail requests charge the address key. Redemption charges "confirmation"
// or "password_reset". Include client identity in the limit. With mail,
// Admit must also work in a background context without a browser session.
type Config struct {
	// FreshAuthMaxAge defaults to ten minutes. Negative values are invalid.
	FreshAuthMaxAge time.Duration
	Store           Store
	Clock           Clock
	Lifetime        time.Duration
	Admit           func(context.Context, Account) bool
	Allow           func(context.Context, string) bool
}

// Service manages accounts and sessions. Use New to construct one.
type Service struct {
	deletion *deletionService
	keys     *apiKeyService
	notices  *mailService
	oidc     *oidcService
	passkeys *passkeyService
	cfg      Config
	factors  TOTPStore
	otp      TOTPConfig
}

// Grant contains bearer material. Do not log it or expose it in JSON.
type Grant struct {
	Account   Account
	Token     string `json:"-"`
	CSRF      string `json:"-"`
	ExpiresAt time.Time
}

// String redacts bearer values.
func (Grant) String() string { return "[session]" }

var (
	// ErrInvalid indicates invalid input.
	ErrInvalid = errors.New("invalid input")
	// ErrForbidden indicates a policy or CSRF refusal.
	ErrForbidden = errors.New("access denied")
	// ErrLimited indicates exhausted attempts.
	ErrLimited = errors.New("too many attempts")
)

// New validates the required dependencies.
func New(c Config) (*Service, error) {
	if c.FreshAuthMaxAge == 0 {
		c.FreshAuthMaxAge = 10 * time.Minute
	}
	if c.FreshAuthMaxAge < 0 || c.Store == nil || c.Clock == nil || c.Admit == nil || c.Allow == nil || c.Lifetime < time.Second {
		return nil, ErrInvalid
	}
	return &Service{cfg: c}, nil
}

func valid(value string, min int) bool {
	if len(value) > 800 || !utf8.ValidString(value) {
		return false
	}
	n := utf8.RuneCountInString(value)
	return n >= min && n <= 200
}

func (s *Service) attempt(ctx context.Context, email, value string, min int) (string, error) {
	if len(email) > 254 || strings.IndexByte(email, '\x00') >= 0 || !valid(value, min) {
		return "", ErrInvalid
	}
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return "", ErrInvalid
	}
	if !s.cfg.Allow(ctx, key) {
		return "", ErrLimited
	}
	return key, nil
}

// Signup creates an unverified account and its first session atomically.
func (s *Service) Signup(ctx context.Context, email, value string) (Grant, error) {
	key, err := s.attempt(ctx, email, value, 10)
	if err != nil {
		return Grant{}, err
	}
	email = strings.TrimSpace(email)
	if !validAddress(email) {
		return Grant{}, ErrInvalid
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Grant{}, err
	}
	a := Account{id, email}
	if !s.cfg.Admit(ctx, a) {
		return Grant{}, ErrForbidden
	}
	hash := password.Hash(value)
	return s.issue(ctx, false, Credential{a, key, &hash}, s.cfg.Store.Create)
}

// Login returns a session or a zero Grant and *ChallengeRequired for enrolled accounts.
func (s *Service) Login(ctx context.Context, email, value string) (Grant, error) {
	key, err := s.attempt(ctx, email, value, 1)
	if err != nil {
		return Grant{}, err
	}
	c, err := s.cfg.Store.Find(ctx, key)
	if err != nil && !errors.Is(err, ErrUnauthorized) {
		return Grant{}, err
	}
	if !password.Verify(c.PasswordHash, value) || err != nil {
		return Grant{}, ErrUnauthorized
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Grant{}, ErrForbidden
	}
	if s.factors != nil {
		if err := s.challenge(ctx, c); err != nil {
			return Grant{}, err
		}
	}
	return s.issue(ctx, true, c, s.cfg.Store.Issue)
}

func (s *Service) issue(ctx context.Context, notify bool, c Credential, save func(context.Context, Credential, Session) error) (Grant, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return Grant{}, err
	}
	now := s.cfg.Clock.Now().UTC()
	g := Grant{c.Account, session.New(), session.New(), now.Add(s.cfg.Lifetime)}
	token, _ := session.Digest(g.Token)
	csrf, _ := session.Digest(g.CSRF)
	if err := save(ctx, c, Session{id, token, csrf, now, g.ExpiresAt}); err != nil {
		return Grant{}, err
	}
	if notify && s.notices != nil {
		s.notices.signIn(c.Account, now)
	}
	return g, nil
}

func (s *Service) authorize(ctx context.Context, token string, proof *string) (Credential, [32]byte, error) {
	h, ok := session.Digest(token)
	if !ok {
		return Credential{}, h, ErrUnauthorized
	}
	c, expected, err := s.cfg.Store.Active(ctx, h, s.cfg.Clock.Now())
	if err != nil {
		return Credential{}, h, err
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Credential{}, h, ErrForbidden
	}
	if proof != nil {
		got, ok := session.Digest(*proof)
		if !ok || subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
			return Credential{}, h, ErrForbidden
		}
	}
	return c, h, nil
}

// Current returns the admitted account behind a live session.
func (s *Service) Current(ctx context.Context, token string) (Account, error) {
	c, _, err := s.authorize(ctx, token, nil)
	return c.Account, err
}

// Logout revokes one session after checking its CSRF proof.
func (s *Service) Logout(ctx context.Context, token, csrf string) error {
	_, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	return s.cfg.Store.Revoke(ctx, h, s.cfg.Clock.Now())
}

// ChangePassword sets or replaces the password and ends all sessions.
func (s *Service) ChangePassword(ctx context.Context, token, csrf, next string, proof CredentialProof) error {
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	if !valid(next, 10) {
		return ErrInvalid
	}
	if proof == (CredentialProof{}) && !s.cfg.Allow(ctx, c.EmailKey) {
		return ErrLimited
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return err
	}
	return factorError(s.cfg.Store.ReplacePassword(ctx, c, h, password.Hash(next), s.cfg.Clock, a))
}

func validAddress(email string) bool {
	addr, err := mail.ParseAddress(email)
	at := strings.LastIndex(email, "@")
	return len(email) <= 254 && !strings.ContainsRune(email, 0) && err == nil && addr.Address == email && at > 0 && strings.Contains(email[at:], ".")
}
