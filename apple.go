// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ostendorf-cloud/accounts-go/internal/sealed"
)

// AppleRevocationConfig selects a versioned 32-byte key. Key must be safe
// for concurrent use and return nil for unknown versions.
type AppleRevocationConfig struct {
	CurrentVersion string
	Key            func(string) []byte `json:"-"`
}

// String hides the key configuration.
func (AppleRevocationConfig) String() string { return "[Apple revocation]" }

// GoString hides the key configuration.
func (c AppleRevocationConfig) GoString() string { return c.String() }

// AppleToken holds an encrypted refresh token for one Apple grant.
type AppleToken struct {
	ID                            uuid.UUID `json:"-"`
	ClientID, Subject, KeyVersion string    `json:"-"`
	Ciphertext                    []byte    `json:"-"`
}

// String hides the grant and ciphertext.
func (AppleToken) String() string { return "[Apple token]" }

// GoString hides the grant and ciphertext.
func (t AppleToken) GoString() string { return t.String() }

// WithAppleRevocation enables encrypted token capture after WithOIDC.
// RunPendingDeletions retries revocation for seven days after acceptance.
func (s *Service) WithAppleRevocation(c AppleRevocationConfig) (*Service, error) {
	if _, ok := s.cfg.Store.(AppleTokenStore); !ok || s.oidc.providerFor(appleIssuer) == nil || c.Key == nil || strings.TrimSpace(c.CurrentVersion) == "" || strings.ContainsRune(c.CurrentVersion, 0) || !utf8.ValidString(c.CurrentVersion) || len(c.Key(c.CurrentVersion)) != 32 {
		return nil, ErrInvalid
	}
	out := *s
	out.apple = &c
	return &out, nil
}

func (t AppleToken) binding() []byte {
	return []byte("accounts-go apple refresh\x00" + t.ClientID + "\x00" + t.Subject)
}

func (s *Service) sealApple(client, subject, raw string) (*AppleToken, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return nil, err
	}
	t := &AppleToken{ID: id, ClientID: client, Subject: subject, KeyVersion: s.apple.CurrentVersion}
	t.Ciphertext, err = sealed.Seal(s.apple.Key(t.KeyVersion), []byte(raw), t.binding())
	if err != nil {
		return nil, err
	}
	return t, nil
}

func (s *Service) withToken(ctx context.Context, id uuid.UUID, t *AppleToken, save func(Store) error) func(Store) error {
	return func(bound Store) error {
		err := save(bound)
		var challenge *ChallengeRequired
		if t == nil || err != nil && !errors.As(err, &challenge) {
			return err
		}
		store, ok := bound.(AppleTokenStore)
		if !ok {
			return ErrInvalid
		}
		if e := store.SaveAppleToken(ctx, id, *t, s.cfg.Clock.Now().UTC()); e != nil {
			return e
		}
		return err
	}
}

// Invited logins use invitedLogin instead, which already owns a transaction.
func (s *Service) identityWork(ctx context.Context, id uuid.UUID, t *AppleToken, save func(Store) error) error {
	if t == nil {
		return save(s.cfg.Store)
	}
	store, ok := s.cfg.Store.(AppleTokenStore)
	if !ok {
		return ErrInvalid
	}
	write := s.withToken(ctx, id, t, save)
	var challenge *ChallengeRequired
	err := store.InvitationTransaction(ctx, func(_ pgx.Tx, bound Store, _ string) error {
		err := write(bound)
		if errors.As(err, &challenge) {
			return nil
		}
		return err
	})
	if err == nil && challenge != nil {
		return challenge
	}
	return err
}

// ErrAppleRevocationAbandoned means the worker erased a remaining token
// with its account after seven days. The wrapped error names the account.
var ErrAppleRevocationAbandoned = errors.New("abandoned Apple revocation")

const appleRetryWindow = 7 * 24 * time.Hour

func (s *Service) revokeApple(ctx context.Context, t AppleToken) (bool, error) {
	p := s.oidc.providerFor(appleIssuer)
	if s.apple == nil || p == nil || p.ClientID != t.ClientID || !p.usable(s.cfg.Clock.Now()) {
		return false, errors.New("missing or expired Apple credentials")
	}
	raw, err := sealed.Open(s.apple.Key(t.KeyVersion), t.Ciphertext, t.binding())
	if err != nil || len(raw) == 0 || len(raw) > 4096 {
		return false, errors.New("cannot decrypt Apple token")
	}
	form := url.Values{"client_id": {p.ClientID}, "client_secret": {p.ClientSecret}, "token": {string(raw)}, "token_type_hint": {"refresh_token"}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, appleIssuer+"/auth/revoke", strings.NewReader(form.Encode()))
	if err != nil {
		return false, errors.New("cannot prepare Apple request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	// Retry on the next pass so an outage cannot stall app cleanup.
	res, err := s.oidc.client.Do(req)
	if err != nil {
		return true, errors.New("failed Apple request")
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return res.StatusCode == 429 || res.StatusCode >= 500, fmt.Errorf("received HTTP %d from Apple", res.StatusCode)
	}
	return false, nil
}

func (s *Service) revokeAccount(ctx context.Context, id uuid.UUID, outage *bool) error {
	store, ok := s.cfg.Store.(AppleTokenStore)
	if !ok {
		return nil
	}
	var failures []error
	for {
		tokens, err := store.DeletionAppleTokens(ctx, id)
		if err != nil {
			return errors.Join(append(failures, errors.New("cannot read Apple tokens"))...)
		}
		for _, t := range tokens {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if *outage {
				return errors.Join(append(failures, errors.New("skipped Apple during outage"))...)
			}
			*outage, err = s.revokeApple(ctx, t)
			if err == nil && store.EraseAppleToken(ctx, id, t) != nil {
				err = errors.New("cannot erase Apple token")
			}
			if err != nil {
				failures = append(failures, err)
			}
		}
		if len(tokens) < 100 || len(failures) > 0 {
			return errors.Join(failures...)
		}
	}
}
