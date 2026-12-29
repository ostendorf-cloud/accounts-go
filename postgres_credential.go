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

func saveAuthorization(ctx context.Context, q *db.Queries, r db.SaveAuthorizationParams) error {
	if !r.CreatedAt.Before(r.ExpiresAt) {
		return ErrUnauthorized
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	r.ID = id
	if r.Stage != "session" {
		if err = q.PruneAuthorizations(ctx, r.CreatedAt); err != nil {
			return err
		}
	}
	return q.SaveAuthorization(ctx, r)
}

func pending(ctx context.Context, q *db.Queries, c Credential, sid uuid.UUID, stage string, binding []byte, now time.Time) (db.AuthorizationRow, error) {
	r, err := q.Authorization(ctx, db.AuthorizationParams{AccountID: c.ID, SessionID: sid, Stage: stage, Binding: binding})
	if err != nil {
		return r, lookupError(err)
	}
	if !now.Before(r.ExpiresAt) {
		return r, ErrUnauthorized
	}
	if r.CredentialDigest != nil {
		err = checkBinding(ctx, q, c, r.CredentialDigest)
	}
	return r, err
}

func complete(ctx context.Context, q *db.Queries, c Credential, sid uuid.UUID, op CredentialOperation, binding [32]byte, now time.Time) error {
	r, err := pending(ctx, q, c, sid, "authorized", binding[:], now)
	if err != nil {
		return err
	}
	if r.Operation != string(op) {
		return ErrUnauthorized
	}
	return q.ConsumeAuthorization(ctx, r.ID)
}

type changeWrite func(*db.Queries, db.SaveAuthorizationParams) error

// The account lock serializes changes to factor policy with every start,
// challenge spend and finish. Only a failed factor check commits a refusal.
func (p postgresStore) change(ctx context.Context, c Credential, h [32]byte, clock Clock, op CredentialOperation, a Authorization, write changeWrite) error {
	var refusal error
	err := p.manage(ctx, c, h, clock, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
		r := db.SaveAuthorizationParams{AccountID: c.ID, SessionID: sid, CreatedAt: now, Operation: string(op), Stage: "authorized"}
		if !a.Password && a.Challenge == nil {
			if a.Factor != nil {
				return ErrInvalid
			}
			if err := requireRecentSignIn(ctx, q, c.ID, sid, now, a.MaxAge); err != nil {
				return err
			}
			return write(q, r)
		}
		verified := false
		r.Verified = &verified
		var challenge uuid.UUID
		if a.Challenge != nil {
			proof, err := pending(ctx, q, c, sid, "challenge", a.Challenge[:], now)
			if err != nil {
				return err
			}
			if a.Password || proof.Operation != string(op) {
				return ErrUnauthorized
			}
			challenge = proof.ID
			verified = *proof.Verified
			r.CredentialDigest = proof.CredentialDigest
		} else {
			if c.PasswordHash == nil {
				return ErrUnauthorized
			}
			digest := sha256.Sum256([]byte(*c.PasswordHash))
			r.CredentialDigest = digest[:]
		}
		active, err := q.HasFactor(ctx, c.ID)
		if err != nil {
			return err
		}
		if a.Factor != nil {
			if !active {
				return ErrUnauthorized
			}
			e, err := q.LockFactor(ctx, c.ID)
			if err != nil {
				return lookupError(err)
			}
			if err = verifyFactor(ctx, q, e, now, a.Factor, &refusal); err != nil || refusal != nil {
				return err
			}
		} else if active && !verified {
			return ErrUnauthorized
		}
		if challenge != uuid.Nil {
			if err = q.ConsumeAuthorization(ctx, challenge); err != nil {
				return err
			}
		}
		return write(q, r)
	})
	if err != nil {
		return err
	}
	return refusal
}

func invalidate(ctx context.Context, q *db.Queries, id uuid.UUID) error {
	if err := eraseChallenges(ctx, q, id); err != nil {
		return err
	}
	return q.ClearAuthorizations(ctx, id)
}

func eraseChallenges(ctx context.Context, q *db.Queries, id uuid.UUID) error {
	if err := q.EraseDeletionChallenges(ctx, id); err != nil {
		return err
	}
	if err := q.ClearMicrosoftChallenges(ctx, id); err != nil {
		return err
	}
	return q.EraseTotpChallenges(ctx, id)
}

func (p postgresStore) BeginEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, f SealedFactor, expiry time.Time, a Authorization) error {
	return p.change(ctx, c, h, clock, SetupTOTP, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		old, err := q.Setup(ctx, c.ID)
		if err == nil {
			r.FailedAttempts, r.LockedUntil = old.FailedAttempts, old.LockedUntil
			if err = q.ConsumeAuthorization(ctx, old.ID); err != nil {
				return err
			}
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		e, err := q.LockFactor(ctx, c.ID)
		if err == nil {
			r.FailedAttempts, r.LockedUntil = e.FailedAttempts, e.LockedUntil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if r.LockedUntil.Valid && r.CreatedAt.Before(r.LockedUntil.Time) {
			return ErrLimited
		}
		digest := sha256.Sum256(f.Ciphertext)
		r.Binding, r.KeyVersion, r.SecretCiphertext, r.ExpiresAt = digest[:], &f.Version, f.Ciphertext, expiry
		return saveAuthorization(ctx, q, r)
	})
}

func saveCodes(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time, hashes [][32]byte) error {
	if len(hashes) != 10 {
		return ErrInvalid
	}
	codes := db.SaveCodesParams{EnrollmentID: id, CreatedAt: now}
	for _, hash := range hashes {
		codeID, err := uuid.NewV7()
		if err != nil {
			return err
		}
		codes.Ids = append(codes.Ids, codeID)
		codes.Hashes = append(codes.Hashes, hash[:])
	}
	return q.SaveCodes(ctx, codes)
}

func (p postgresStore) ConfirmEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, hashes [][32]byte) error {
	var refusal error
	err := p.manage(ctx, c, h, clock, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
		r, err := q.Setup(ctx, c.ID)
		if err != nil {
			return lookupError(err)
		}
		if r.KeyVersion == nil || r.SessionID != sid || !now.Before(r.ExpiresAt) {
			return ErrUnauthorized
		}
		if r.CredentialDigest != nil {
			if err = checkBinding(ctx, q, c, r.CredentialDigest); err != nil {
				return err
			}
		}
		old, err := q.LockFactor(ctx, c.ID)
		exists := err == nil
		if exists {
			r.FailedAttempts, r.LockedUntil = old.FailedAttempts, old.LockedUntil
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if r.LockedUntil.Valid {
			if now.Before(r.LockedUntil.Time) {
				return ErrLimited
			}
			r.FailedAttempts = 0
		}
		step, recovery, err := v(SealedFactor{*r.KeyVersion, r.SecretCiphertext}, 0, now)
		if errors.Is(err, ErrUnauthorized) || err == nil && (step <= 0 || recovery != nil) {
			failures, until := failedFactor(now, r.FailedAttempts, &refusal)
			if exists {
				return q.FailFactor(ctx, db.FailFactorParams{ID: old.ID, FailedAttempts: failures, LockedUntil: until, UpdatedAt: now})
			}
			return q.FailSetup(ctx, db.FailSetupParams{ID: r.ID, FailedAttempts: failures, LockedUntil: until, UpdatedAt: now})
		}
		if err != nil {
			return err
		}
		if exists {
			if err = q.RetireFactor(ctx, db.RetireFactorParams{ID: old.ID, AtTime: now}); err != nil {
				return err
			}
		}
		if err = invalidate(ctx, q, c.ID); err != nil {
			return err
		}
		if err = q.BeginFactor(ctx, db.BeginFactorParams{ID: r.ID, AccountID: c.ID, SessionID: pgtype.UUID{Bytes: sid, Valid: true}, KeyVersion: *r.KeyVersion, SecretCiphertext: r.SecretCiphertext, PendingExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt}); err != nil {
			return err
		}
		if err = q.AcceptFactor(ctx, db.AcceptFactorParams{ID: r.ID, LastUsedStep: step, UpdatedAt: now}); err != nil {
			return err
		}
		if err = saveCodes(ctx, q, r.ID, now, hashes); err != nil {
			return err
		}
		return q.RevokeOthers(ctx, db.RevokeOthersParams{AccountID: c.ID, ID: sid, AtTime: now})
	})
	if err != nil {
		return err
	}
	return refusal
}

func failedFactor(now time.Time, count int32, refusal *error) (int32, pgtype.Timestamptz) {
	*refusal = ErrUnauthorized
	if count >= 4 {
		*refusal = ErrLimited
		return 5, pgtype.Timestamptz{Time: now.Add(15 * time.Minute), Valid: true}
	}
	return count + 1, pgtype.Timestamptz{}
}

func (p postgresStore) DisableEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, a Authorization) error {
	return p.change(ctx, c, h, clock, DisableTOTP, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		e, err := q.LockFactor(ctx, c.ID)
		if err != nil {
			return lookupError(err)
		}
		if !e.ConfirmedAt.Valid {
			return ErrUnauthorized
		}
		if err = invalidate(ctx, q, c.ID); err != nil {
			return err
		}
		return q.RetireFactor(ctx, db.RetireFactorParams{ID: e.ID, AtTime: r.CreatedAt})
	})
}

func (p postgresStore) ReplaceCodes(ctx context.Context, c Credential, h [32]byte, clock Clock, a Authorization, hashes [][32]byte) error {
	return p.change(ctx, c, h, clock, RegenerateCodes, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		e, err := q.LockFactor(ctx, c.ID)
		if err != nil {
			return lookupError(err)
		}
		if !e.ConfirmedAt.Valid {
			return ErrUnauthorized
		}
		if err = q.EraseTotpRecoveryCodes(ctx, c.ID); err != nil {
			return err
		}
		return saveCodes(ctx, q, e.ID, r.CreatedAt, hashes)
	})
}

func (p postgresStore) start(ctx context.Context, c Credential, h [32]byte, clock Clock, kind string, op CredentialOperation, a Authorization, binding [32]byte, expiry time.Time, save func(*db.Queries, uuid.UUID) error) error {
	write := func(q *db.Queries, r db.SaveAuthorizationParams) error {
		if !r.CreatedAt.Before(expiry) {
			return ErrUnauthorized
		}
		if kind != "deletion" {
			r.Binding, r.ExpiresAt = binding[:], expiry
			if err := saveAuthorization(ctx, q, r); err != nil {
				return err
			}
		}
		return save(q, r.SessionID)
	}
	if kind == "register" || kind == "link" {
		if kind == "register" && op != RegisterPasskey || kind == "link" && op != LinkOIDC {
			return ErrInvalid
		}
		return p.change(ctx, c, h, clock, op, a, write)
	}
	return p.manage(ctx, c, h, clock, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
		return write(q, db.SaveAuthorizationParams{Stage: "start", Operation: string(op), CreatedAt: now, AccountID: c.ID, SessionID: sid})
	})
}

func saveCredentialProof(ctx context.Context, q *db.Queries, c Credential, clock Clock, binding [32]byte, proof db.SaveDeletionChallengeParams) error {
	now := clock.Now().UTC()
	r, err := pending(ctx, q, c, proof.SessionID, "start", binding[:], now)
	if err != nil {
		return err
	}
	if err = q.ConsumeAuthorization(ctx, r.ID); err != nil {
		return err
	}
	return saveAuthorization(ctx, q, db.SaveAuthorizationParams{AccountID: c.ID, SessionID: proof.SessionID, CreatedAt: now, ExpiresAt: r.ExpiresAt, Stage: "challenge", Operation: r.Operation, Binding: proof.ChallengeHash, CredentialDigest: proof.CredentialDigest, Verified: &proof.Verified})
}

func requireRecentSignIn(ctx context.Context, q *db.Queries, account, sid uuid.UUID, now time.Time, maxAge time.Duration) error {
	m, err := q.RecentSignIn(ctx, db.RecentSignInParams{AccountID: account, SessionID: sid})
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if err != nil || maxAge <= 0 || now.Before(m.CreatedAt) || now.Sub(m.CreatedAt) > maxAge || !now.Before(m.ExpiresAt) {
		return ErrFreshAuthenticationRequired
	}
	return nil
}
