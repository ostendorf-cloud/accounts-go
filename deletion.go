// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// DeletionConfig enables self-service deletion. Cleanup must tolerate concurrent
// retries for the same UUID. Return true only after removing app references.
//
// Check is optional and can refuse with a DeletionRefusal. It runs when the
// person asks and again when they confirm by link, each time in the transaction
// that holds the account lock. Any error rolls back. Use only tx, never commit
// it and cause no effects outside it. To protect a last owner, lock the shared
// ownership record first, then count owners whose account has no deleted_at.
// Every other change of ownership must take the same lock.
type DeletionConfig struct {
	Check   DeletionCheck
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

// DeletionRefusal is the stable reason code of a refusal by DeletionConfig.Check,
// for example "last_owner". The API shows it to the person. Use 1 to 64
// lowercase ASCII letters, digits and underscores, starting with a letter.
type DeletionRefusal string

func (r DeletionRefusal) Error() string { return "account deletion refused: " + string(r) }

func (r DeletionRefusal) valid() bool {
	if len(r) == 0 || len(r) > 64 || r[0] < 'a' || r[0] > 'z' {
		return false
	}
	for _, c := range []byte(r) {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

func (d *deletionService) check(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
	if d.Check == nil {
		return nil
	}
	err := d.Check(ctx, tx, id)
	var refusal DeletionRefusal
	if errors.As(err, &refusal) {
		if !refusal.valid() {
			return errors.New("account deletion refused with an invalid reason code")
		}
		return refusal
	}
	if err != nil {
		return fmt.Errorf("check account deletion: %w", err)
	}
	return nil
}

// DeletionOutcome tells a queued email apart from a disabled account.
type DeletionOutcome = api.DeletionResultStatus

const (
	// DeletionPending means a link is queued and the account stays usable.
	DeletionPending = api.DeletionResultStatusConfirmationPending
	// DeletionAccepted means the account is disabled and cleanup is queued.
	DeletionAccepted = api.DeletionResultStatusAccepted
)

type (
	// DeletionStatus tells whether deletion needs a link and whether one is live.
	DeletionStatus = api.DeletionStatus
	// DeletionPreview names the account behind a link.
	DeletionPreview = api.DeletionPreview
)

const deletionLinkLifetime = 30 * time.Minute

// DeletionRequest identifies pending cleanup across restarts.
type DeletionRequest struct {
	AccountID   uuid.UUID
	RequestedAt time.Time
}

// DeletionProof carries either a password or a deletion challenge and
// the second factor required by the account's sign-in policy. Its zero value
// relies on the recent full sign-in. See Service.DeleteAccount for who may use it.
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

// DeleteAccount requests deletion of the current account. With mail and a
// verified address it queues a link and returns DeletionPending.
// ConfirmAccountDeletion then disables the account. Otherwise explicit proof
// disables the account, revokes all sessions and keys and returns
// DeletionAccepted. Cleanup runs separately. ErrLimited also reports a full mail
// queue. The account then stays usable and the caller can retry.
//
// A zero proof serves accounts without a password, usable passkey or usable
// linked provider. It needs a RecentDeletionStore, mail and a verified address,
// and never returns DeletionAccepted. ErrFreshAuthenticationRequired means that
// the full sign-in of this session is older than Config.FreshAuthMaxAge. Sign in
// again. ErrInvalid means that this path is closed to the account.
func (s *Service) DeleteAccount(ctx context.Context, token, csrf string, p DeletionProof) (DeletionOutcome, error) {
	return s.deleteAccount(ctx, token, csrf, p, nil)
}

func (s *Service) deleteAccount(ctx context.Context, token, csrf string, p DeletionProof, expected *bool) (DeletionOutcome, error) {
	if s.deletion == nil {
		return "", ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return "", err
	}
	a, err := s.authorization(ctx, c, CredentialProof(p))
	if err != nil {
		return "", err
	}
	intent := DeletionIntent{
		Password: a.Password, Challenge: a.Challenge, Factor: a.Factor, Check: s.deletion.check,
		ExpectedEmailConfirmationRequired: expected,
	}
	recent := a.MaxAge != 0
	if recent {
		if _, ok := s.deletion.DeletionStore.(RecentDeletionStore); !ok {
			return "", ErrInvalid
		}
		if !s.cfg.Allow(ctx, c.EmailKey) {
			return "", ErrLimited
		}
		intent.MaxAge, intent.FirstFactors = a.MaxAge, s.firstFactors()
		intent.FirstFactors.EmailSignIn = false
	}
	var msg Message
	if s.notices != nil {
		now := s.cfg.Clock.Now().UTC().Truncate(time.Microsecond)
		msg = Message{Purpose: DeletionConfirmation, Recipient: c.Email, EventTime: now, Token: session.New(), ExpiresAt: now.Add(deletionLinkLifetime)}
		digest, _ := session.Digest(msg.Token)
		intent.Link = &MailLink{DeletionConfirmation, digest, now, msg.ExpiresAt}
	}
	confirm, err := s.deletion.RequestDeletion(ctx, c, h, s.cfg.Clock, intent)
	if err != nil {
		return "", factorError(err)
	}
	if !confirm {
		if recent {
			return "", ErrInvalid
		}
		return DeletionAccepted, nil
	}
	if err := s.submitLink(ctx, msg, intent.Link.Digest, s.notices.ForgetMail); err != nil {
		return "", err
	}
	return DeletionPending, nil
}

// AccountDeletion reads the deletion state of the current account.
func (s *Service) AccountDeletion(ctx context.Context, token string) (DeletionStatus, error) {
	if s.deletion == nil {
		return DeletionStatus{}, ErrForbidden
	}
	c, _, err := s.authorize(ctx, token, nil)
	if err != nil {
		return DeletionStatus{}, err
	}
	verified, pending, err := s.deletion.DeletionState(ctx, c.ID, s.cfg.Clock.Now())
	if err != nil {
		return DeletionStatus{}, err
	}
	mail := s.notices != nil
	return DeletionStatus{EmailConfirmationRequired: mail && verified, Pending: mail && pending}, nil
}

// WithdrawAccountDeletion invalidates a waiting link. It needs no fresh proof
// and succeeds without a link. An accepted deletion cannot be withdrawn.
func (s *Service) WithdrawAccountDeletion(ctx context.Context, token, csrf string) error {
	if s.deletion == nil {
		return ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	return s.deletion.WithdrawDeletion(ctx, c, h, s.cfg.Clock)
}

func (s *Service) deletionLink(ctx context.Context, token string) (Credential, [32]byte, time.Time, error) {
	if s.deletion == nil {
		return Credential{}, [32]byte{}, time.Time{}, ErrForbidden
	}
	h, ok := session.Digest(token)
	if !ok || s.notices == nil {
		return Credential{}, h, time.Time{}, ErrInvalid
	}
	if !s.cfg.Allow(ctx, string(DeletionConfirmation)) {
		return Credential{}, h, time.Time{}, ErrLimited
	}
	c, expiry, err := s.deletion.DeletionCandidate(ctx, h, s.cfg.Clock.Now())
	if errors.Is(err, ErrUnauthorized) || err == nil && !s.cfg.Admit(ctx, c.Account) {
		err = ErrInvalid
	}
	return c, h, expiry, err
}

// PreviewAccountDeletion names the account behind a link without spending it.
// Every unusable link returns ErrInvalid. Limit calls by client.
func (s *Service) PreviewAccountDeletion(ctx context.Context, token string) (DeletionPreview, error) {
	c, _, expiry, err := s.deletionLink(ctx, token)
	if err != nil {
		return DeletionPreview{}, err
	}
	return DeletionPreview{Email: c.Email, ExpiresAt: expiry.UTC()}, nil
}

// ConfirmAccountDeletion spends a link and disables the account behind it,
// independently of any session. Call it only after an explicit click. Every
// unusable link returns ErrInvalid. After a DeletionRefusal the link stays valid
// until it expires.
func (s *Service) ConfirmAccountDeletion(ctx context.Context, token string) error {
	c, h, _, err := s.deletionLink(ctx, token)
	if err != nil {
		return err
	}
	err = s.deletion.ConfirmDeletion(ctx, c, h, s.cfg.Clock, s.deletion.check)
	if errors.Is(err, ErrUnauthorized) {
		return ErrInvalid
	}
	return err
}

// RunPendingDeletions makes one ordered pass. Deferred requests and errors
// remain pending. Schedule another pass at startup and periodically. With mail,
// a verified address receives one DeletionCompleted notice after its erasure.
// The notice is best effort.
func (s *Service) RunPendingDeletions(ctx context.Context) error {
	if s.deletion == nil {
		return ErrForbidden
	}
	const size = 64
	var outage bool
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
			revokeErr := s.revokeAccount(ctx, request.AccountID, &outage)
			if revokeErr != nil {
				failures = append(failures, fmt.Errorf("revoke Apple for account %s: %w", request.AccountID, revokeErr))
			}
			if ctx.Err() != nil {
				return errors.Join(append(failures, ctx.Err())...)
			}
			complete, err := s.deletion.Cleanup(ctx, request.AccountID, request.RequestedAt)
			if ctx.Err() != nil {
				return errors.Join(append(failures, ctx.Err())...)
			}
			if complete && err == nil {
				now := s.cfg.Clock.Now().UTC()
				if revokeErr != nil && now.Before(request.RequestedAt.Add(appleRetryWindow)) {
					continue
				}
				var recipient string
				recipient, err = s.deletion.CompleteDeletion(ctx, request.AccountID, now)
				if (err == nil || errors.Is(err, ErrAppleRevocationAbandoned)) && recipient != "" && s.notices != nil {
					s.notices.deleted(recipient, now)
				}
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

// DeleteAccountAsOperator accepts deletion without admission or an email link.
// Trusted server code must confirm with the operator and write an audit entry
// with the operator's name. Repeating an accepted deletion succeeds.
func (s *Service) DeleteAccountAsOperator(ctx context.Context, accountID uuid.UUID) error {
	store, ok := s.cfg.Store.(OperatorDeletionStore)
	if s.deletion == nil || !ok {
		return ErrForbidden
	}
	if accountID == uuid.Nil {
		return ErrInvalid
	}
	return store.DeleteAsOperator(ctx, accountID, s.cfg.Clock, s.deletion.check)
}
