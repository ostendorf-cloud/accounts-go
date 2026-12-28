// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"github.com/ostendorf-cloud/accounts-go/internal/totp"
)

// TOTPConfig names the authenticator issuer and current encryption key.
// Key must safely support concurrent reads and return 32 bytes or nil if missing.
type TOTPConfig struct {
	Issuer, CurrentVersion string
	Key                    func(string) []byte `json:"-"`
}

// NewWithTOTP enables enrollment and challenge completion on a TOTPStore.
func NewWithTOTP(c Config, o TOTPConfig) (*Service, error) {
	s, err := New(c)
	f, ok := c.Store.(TOTPStore)
	if err != nil || !ok || o.Key == nil {
		return nil, ErrInvalid
	}
	if strings.TrimSpace(o.Issuer) == "" || strings.ContainsAny(o.Issuer, ":\r\n\x00") || !utf8.ValidString(o.Issuer) {
		return nil, ErrInvalid
	}
	if strings.TrimSpace(o.CurrentVersion) == "" || strings.ContainsRune(o.CurrentVersion, 0) ||
		!utf8.ValidString(o.CurrentVersion) || len(o.Key(o.CurrentVersion)) != 32 {
		return nil, ErrInvalid
	}
	s.factors = f
	s.otp = o
	return s, nil
}

// ChallengeRequired carries a short-lived login challenge without session authority.
type ChallengeRequired struct {
	Challenge string `json:"-"`
	ExpiresAt time.Time
}

func (ChallengeRequired) Error() string    { return "second factor required" }
func (ChallengeRequired) GoString() string { return "[challenge]" }

// Provisioning contains an otpauth URI for the initiating browser.
type Provisioning struct {
	URI       string `json:"-"`
	ExpiresAt time.Time
}

func (Provisioning) String() string   { return "[provisioning]" }
func (Provisioning) GoString() string { return "[provisioning]" }

// RecoveryCodes contains the only plaintext copy. Display Codes once.
type RecoveryCodes struct {
	Codes []string `json:"-"`
}

func (RecoveryCodes) String() string   { return "[recovery codes]" }
func (RecoveryCodes) GoString() string { return "[recovery codes]" }

// Proof requires exactly one authenticator or recovery code.
type Proof struct {
	TOTPCode     string `json:"-"`
	RecoveryCode string `json:"-"`
}

func (Proof) String() string   { return "[proof]" }
func (Proof) GoString() string { return "[proof]" }
func (Grant) GoString() string { return "[session]" }

func (s *Service) challenge(ctx context.Context, c Credential) error {
	v := session.New()
	h, _ := session.Digest(v)
	expiry := s.cfg.Clock.Now().UTC().Add(5 * time.Minute)
	active, err := s.factors.StartChallenge(ctx, c, h, s.cfg.Clock, expiry)
	if err != nil {
		return err
	}
	if active {
		return &ChallengeRequired{v, expiry}
	}
	return nil
}

func (p Proof) validate() error {
	if (p.TOTPCode == "") == (p.RecoveryCode == "") {
		return ErrInvalid
	}
	_, validRecovery := totp.Hash(p.RecoveryCode)
	if p.TOTPCode != "" {
		if len(p.TOTPCode) != 6 || strings.Trim(p.TOTPCode, "0123456789") != "" {
			return ErrInvalid
		}
	} else if !validRecovery {
		return ErrInvalid
	}
	return nil
}

var errUnreadableFactor = errors.New("cannot open authenticator secret")

// Hide key and ciphertext failures after the store rolls back the attempt.
func factorError(err error) error {
	if errors.Is(err, errUnreadableFactor) {
		return ErrUnauthorized
	}
	return err
}

func (s *Service) verifier(c Credential, p Proof) FactorVerifier {
	hash, validRecovery := totp.Hash(p.RecoveryCode)
	return func(f SealedFactor, last int64, now time.Time) (int64, *[32]byte, error) {
		raw, err := totp.Open(s.otp.Key(f.Version), c.ID, f.Ciphertext)
		if err != nil {
			return 0, nil, errUnreadableFactor
		}
		if validRecovery {
			return last, &hash, nil
		}
		step, ok := totp.Match(raw, p.TOTPCode, now, last)
		if !ok {
			return 0, nil, ErrUnauthorized
		}
		return step, nil, nil
	}
}

// CompleteLogin exchanges a challenge and a fresh proof for a new session.
func (s *Service) CompleteLogin(ctx context.Context, challenge string, p Proof) (Grant, error) {
	if s.factors == nil {
		return Grant{}, ErrUnauthorized
	}
	h, ok := session.Digest(challenge)
	if !ok || p.validate() != nil {
		return Grant{}, ErrInvalid
	}
	c, err := s.factors.ChallengeCredential(ctx, h)
	if err != nil {
		return Grant{}, err
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Grant{}, ErrForbidden
	}
	verify := s.verifier(c, p)
	policy := s.policy
	policy.EmailSignIn = s.emailLinks != nil
	return s.issue(ctx, true, c, func(ctx context.Context, c Credential, g Session) error {
		if store, ok := s.factors.(MicrosoftImportStore); ok {
			return factorError(store.FinishMicrosoftChallenge(ctx, c, h, s.cfg.Clock, verify, g, policy, func(client, issuer string) bool {
				p := s.oidc.providerFor(issuer)
				return p != nil && p.tenant != "" && p.ClientID == client && p.usable(s.cfg.Clock.Now())
			}))
		}
		return factorError(s.factors.FinishChallenge(ctx, c, h, s.cfg.Clock, verify, g, policy))
	})
}

// BeginTOTP replaces pending setup for this session. Confirmation activates it.
func (s *Service) BeginTOTP(ctx context.Context, token, csrf string, proof CredentialProof) (Provisioning, error) {
	if s.factors == nil {
		return Provisioning{}, ErrUnauthorized
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return Provisioning{}, factorError(err)
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return Provisioning{}, err
	}
	o := s.otp
	sealed, uri, err := totp.Setup(o.Key(o.CurrentVersion), c.ID, o.Issuer, c.Email)
	if err != nil {
		return Provisioning{}, factorError(err)
	}
	expiry := s.cfg.Clock.Now().UTC().Add(10 * time.Minute)
	if err = s.factors.BeginEnrollment(ctx, c, h, s.cfg.Clock, SealedFactor{o.CurrentVersion, sealed}, expiry, a); err != nil {
		return Provisioning{}, factorError(err)
	}
	return Provisioning{uri, expiry}, nil
}

// ConfirmTOTP activates the pending secret and revokes every other session.
func (s *Service) ConfirmTOTP(ctx context.Context, token, csrf, code string) (RecoveryCodes, error) {
	if s.factors == nil {
		return RecoveryCodes{}, ErrUnauthorized
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return RecoveryCodes{}, err
	}
	p := Proof{TOTPCode: code}
	if err := p.validate(); err != nil {
		return RecoveryCodes{}, err
	}
	codes, hashes := totp.Codes()
	if err = s.factors.ConfirmEnrollment(ctx, c, h, s.cfg.Clock, s.verifier(c, p), hashes); err != nil {
		return RecoveryCodes{}, factorError(err)
	}
	return RecoveryCodes{codes}, nil
}

// DisableTOTP retires the active factor and its codes.
func (s *Service) DisableTOTP(ctx context.Context, token, csrf string, proof CredentialProof) error {
	if s.factors == nil {
		return ErrUnauthorized
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return err
	}
	return factorError(s.factors.DisableEnrollment(ctx, c, h, s.cfg.Clock, a))
}

// RegenerateRecoveryCodes replaces all codes for the current factor.
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, token, csrf string, proof CredentialProof) (RecoveryCodes, error) {
	if s.factors == nil {
		return RecoveryCodes{}, ErrUnauthorized
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return RecoveryCodes{}, err
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return RecoveryCodes{}, err
	}
	codes, hashes := totp.Codes()
	if err = s.factors.ReplaceCodes(ctx, c, h, s.cfg.Clock, a, hashes); err != nil {
		return RecoveryCodes{}, factorError(err)
	}
	return RecoveryCodes{codes}, nil
}
