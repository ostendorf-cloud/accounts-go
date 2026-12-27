// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// DeletionConfig enables self-service deletion. Cleanup must tolerate concurrent
// retries for the same UUID. Return true only after removing app references.
type DeletionConfig struct {
	Cleanup func(ctx context.Context, accountID uuid.UUID, requestedAt time.Time) (complete bool, err error)
}

type deletionService struct {
	DeletionStore
	DeletionConfig
}

// WithDeletion returns a copy with account deletion enabled.
func (s *Service) WithDeletion(config DeletionConfig) (*Service, error) {
	store, ok := s.cfg.Store.(DeletionStore)
	if !ok || config.Cleanup == nil {
		return nil, ErrInvalid
	}
	next := *s
	next.deletion = &deletionService{store, config}
	return &next, nil
}

// DeletionRequest identifies pending cleanup across restarts.
type DeletionRequest struct {
	AccountID   uuid.UUID
	RequestedAt time.Time
}

// DeletionProof carries either a password or a deletion challenge and
// the second factor required by the account's sign-in policy.
type DeletionProof struct {
	Password, Challenge string `json:"-"`
	Factor              Proof
}

func (DeletionProof) String() string   { return "[deletion proof]" }
func (DeletionProof) GoString() string { return "[deletion proof]" }

// DeletionChallenge signals successful provider reauthentication from
// CompleteOIDC. Submit the challenge to DeleteAccount before expiry.
type DeletionChallenge struct {
	Challenge string `json:"-"`
	ExpiresAt time.Time
}

func (DeletionChallenge) Error() string    { return "deletion confirmation required" }
func (DeletionChallenge) GoString() string { return "[deletion challenge]" }

// DeleteAccount disables the current account and queues cleanup. A successful
// return means all sessions and keys are revoked. Cleanup runs separately.
func (s *Service) DeleteAccount(ctx context.Context, token, csrf string, p DeletionProof) error {
	if s.deletion == nil {
		return ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	if (p.Password == "") == (p.Challenge == "") || p.Password != "" && !valid(p.Password, 1) {
		return ErrInvalid
	}
	var verify FactorVerifier
	if p.Factor != (Proof{}) {
		if err = p.Factor.validate(); err != nil {
			return err
		}
		if s.factors == nil {
			return ErrUnauthorized
		}
		verify = s.verifier(c, p.Factor)
	}
	if !s.cfg.Allow(ctx, c.EmailKey) {
		return ErrLimited
	}
	var challenge *[32]byte
	if p.Challenge != "" {
		digest, ok := session.Digest(p.Challenge)
		if !ok {
			return ErrInvalid
		}
		challenge = &digest
	} else if !password.Verify(c.PasswordHash, p.Password) {
		return ErrUnauthorized
	}
	return factorError(s.deletion.AcceptDeletion(ctx, c, h, s.cfg.Clock, challenge, verify))
}

// RunPendingDeletions makes one ordered pass. Deferred requests and errors
// remain pending. Schedule another pass at startup and periodically.
func (s *Service) RunPendingDeletions(ctx context.Context) error {
	if s.deletion == nil {
		return ErrForbidden
	}
	const size = 64
	var cursor *DeletionRequest
	var failures []error
	for {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		page, err := s.deletion.PendingDeletions(ctx, cursor, size)
		if err != nil {
			return errors.Join(append(failures, err)...)
		}
		for _, request := range page {
			if err := ctx.Err(); err != nil {
				return errors.Join(append(failures, err)...)
			}
			cursor = &request
			complete, err := s.deletion.Cleanup(ctx, request.AccountID, request.RequestedAt)
			if ctx.Err() != nil {
				return errors.Join(append(failures, ctx.Err())...)
			}
			if complete && err == nil {
				err = s.deletion.CompleteDeletion(ctx, request.AccountID, s.cfg.Clock.Now().UTC())
			}
			if err != nil {
				failures = append(failures, fmt.Errorf("delete account %s: %w", request.AccountID, err))
			}
		}
		if len(page) < size {
			return errors.Join(failures...)
		}
	}
}
