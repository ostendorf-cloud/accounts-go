// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

func (p postgresStore) ResolveEmailSignIn(ctx context.Context, key string) (Account, error) {
	q := p.schema.Queries(p.pool)
	a, err := q.EmailOwner(ctx, key)
	if errors.Is(err, pgx.ErrNoRows) {
		return Account{}, nil
	}
	if err != nil {
		return Account{}, err
	}
	if a.DeletedAt.Valid || !a.EmailVerifiedAt.Valid {
		return Account{}, ErrUnauthorized
	}
	return Account{a.ID, a.Email}, nil
}

func lockEmailTarget(ctx context.Context, q *db.Queries, t EmailSignInTarget) (time.Time, error) {
	a, err := q.LockEmailOwner(ctx, t.EmailKey)
	if t.Signup && errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, lookupError(err)
	}
	if t.Signup || a.ID != t.ID || a.Email != t.Email || !a.EmailVerifiedAt.Valid || a.DeletedAt.Valid {
		return time.Time{}, ErrUnauthorized
	}
	return a.EmailVerifiedAt.Time, nil
}

func (p postgresStore) IssueEmailSignIn(ctx context.Context, t EmailSignInTarget, id uuid.UUID, l MailLink, clock Clock) error {
	// Invited requests already pruned before opening the outer transaction.
	bound, invited := p.pool.(*invitationTx)
	if !invited {
		if err := p.pruneLogin(ctx, "email", clock.Now()); err != nil {
			return err
		}
	}
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		if _, err := lockEmailTarget(ctx, q, t); err != nil {
			return err
		}
		param := db.SaveEmailSignInParams{ID: id, Email: t.Email, EmailKey: t.EmailKey, TokenHash: l.Digest[:], CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt}
		owner := pgtype.UUID{Bytes: t.ID, Valid: true}
		if t.Signup {
			if err := q.LockEmailProposal(ctx, t.EmailKey); err != nil {
				return err
			}
			param.ProposedID = owner
		} else {
			param.AccountID = owner
		}
		// The account or proposal lock serializes replacements for this address.
		previous, err := q.PreviousEmailProof(ctx, t.EmailKey)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		n, err := q.SaveEmailSignIn(ctx, param)
		if err != nil {
			return err
		}
		if n == 0 || !clock.Now().Before(l.ExpiresAt) {
			return ErrUnauthorized
		}
		// A concurrent signup may have committed while the address lock waited.
		if t.Signup {
			_, err = q.EmailOwner(ctx, t.EmailKey)
			if err == nil {
				return ErrUnauthorized
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		if invited {
			bound.replacedEmailProof = previous
		} else if previous != nil {
			return q.ForgetBinding(ctx, previous)
		}
		return nil
	})
}

func (p postgresStore) ForgetEmailSignIn(ctx context.Context, h [32]byte) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		if err := q.CancelEmailSignIn(ctx, h[:]); err != nil {
			return err
		}
		return q.ForgetBinding(ctx, h[:])
	})
}

func (p postgresStore) EmailSignInCandidate(ctx context.Context, h [32]byte, now time.Time) (EmailSignInTarget, error) {
	r, err := p.schema.Queries(p.pool).EmailSignInCandidate(ctx, db.EmailSignInCandidateParams{TokenHash: h[:], ExpiresAt: now})
	if err != nil {
		return EmailSignInTarget{}, lookupError(err)
	}
	id := r.AccountID.Bytes
	if r.ProposedID.Valid {
		id = r.ProposedID.Bytes
	}
	return EmailSignInTarget{Account{id, r.Email}, r.EmailKey, r.ProposedID.Valid}, nil
}

func emailBinding(a Account, verified time.Time) [32]byte {
	return sha256.Sum256([]byte("email_sign_in\x00" + a.ID.String() + "\x00" + a.Email + "\x00" + verified.UTC().Format(time.RFC3339Nano)))
}

func (p postgresStore) RedeemEmailSignIn(ctx context.Context, t EmailSignInTarget, h [32]byte, clock Clock, challenge *[32]byte, s Session) (bool, error) {
	pending, _, err := p.redeemEmail(ctx, t, h, clock, challenge, false, challenge != nil, false, s)
	return pending, err
}

func (p postgresStore) RedeemEmailWithPasskeys(ctx context.Context, t EmailSignInTarget, h [32]byte, clock Clock, challenge [32]byte, totp, invited bool, s Session) (bool, bool, error) {
	return p.redeemEmail(ctx, t, h, clock, &challenge, true, totp, invited, s)
}

func (p postgresStore) redeemEmail(ctx context.Context, t EmailSignInTarget, h [32]byte, clock Clock, challenge *[32]byte, enabled, totp, invited bool, s Session) (bool, bool, error) {
	pending, required := false, false
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		verified, err := lockEmailTarget(ctx, q, t)
		if err != nil {
			return err
		}
		if t.Signup {
			// Claim the unique address before locking the proof. A failed
			// redemption rolls this insertion back with the session.
			n, err := q.CreateEmailAccount(ctx, db.CreateEmailAccountParams{ID: t.ID, Email: t.Email, EmailKey: t.EmailKey, CreatedAt: s.CreatedAt})
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrUnauthorized
			}
		}
		expiry, err := q.SpendEmailSignIn(ctx, db.SpendEmailSignInParams{TokenHash: h[:], UpdatedAt: s.CreatedAt, EmailKey: t.EmailKey, Email: t.Email, Owner: t.ID, Signup: t.Signup})
		if err != nil {
			return lookupError(err)
		}
		e, err := q.LockFactor(ctx, t.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now := clock.Now().UTC()
		if !now.Before(expiry) || !now.Before(s.ExpiresAt) {
			return ErrUnauthorized
		}
		required, err = q.EmailPolicy(ctx, t.ID)
		if err != nil {
			return err
		}
		if required && !enabled || e.ConfirmedAt.Valid && !totp {
			return ErrUnauthorized
		}
		if !required && !e.ConfirmedAt.Valid {
			return insert(ctx, q, t.ID, s)
		}
		deadline := s.CreatedAt.Add(5 * time.Minute)
		if challenge == nil || !now.Before(deadline) {
			return ErrUnauthorized
		}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		binding := emailBinding(t.Account, verified)
		pending = e.ConfirmedAt.Valid
		if required {
			return startEmailLogin(ctx, q, db.StartEmailChallengeParams{ID: id, AccountID: t.ID, Stage: "login", ChallengeHash: challenge[:], EmailBinding: binding[:], CreatedAt: now, ExpiresAt: deadline, Invited: invited}, e)
		}
		return q.StartChallenge(ctx, db.StartChallengeParams{ID: id, EnrollmentID: e.ID, ChallengeHash: challenge[:], PasswordDigest: binding[:], CreatedAt: now, ExpiresAt: deadline})
	})
	return pending, required, err
}
