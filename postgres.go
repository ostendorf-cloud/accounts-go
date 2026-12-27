// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

type postgresStore struct{ pool *pgxpool.Pool }

// NewPostgres returns a store. The caller owns the pool and migration schedule.
func NewPostgres(pool *pgxpool.Pool) Store { return postgresStore{pool} }

// Migrate applies outstanding library migrations.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error { return db.Migrate(ctx, pool, false) }

// Rollback reverses one library migration. Stop account traffic first.
func Rollback(ctx context.Context, pool *pgxpool.Pool) error { return db.Migrate(ctx, pool, true) }

func lookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}

func insert(ctx context.Context, q *db.Queries, id uuid.UUID, s Session) error {
	return q.CreateSession(ctx, db.CreateSessionParams{ID: s.ID, AccountID: id, TokenHash: s.TokenHash[:], CsrfHash: s.CSRFHash[:], CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt})
}

func (p postgresStore) Create(ctx context.Context, c Credential, s Session) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		n, err := q.CreateAccount(ctx, db.CreateAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, PasswordHash: c.PasswordHash, CreatedAt: s.CreatedAt})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrConflict
		}
		return insert(ctx, q, c.ID, s)
	})
}

func (p postgresStore) Find(ctx context.Context, key string) (Credential, error) {
	a, err := db.New(p.pool).Find(ctx, key)
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) locked(ctx context.Context, c Credential, fn func(*db.Queries) error) error {
	// Read dependent rows with a fresh snapshot after waiting for the owner.
	return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := db.New(tx)
		if _, err := q.LockAccount(ctx, db.LockAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, PasswordHash: c.PasswordHash}); err != nil {
			return lookupError(err)
		}
		return fn(q)
	})
}

func (p postgresStore) Issue(ctx context.Context, c Credential, s Session) error {
	if c.PasswordHash == nil {
		return ErrUnauthorized
	}
	return p.locked(ctx, c, func(q *db.Queries) error {
		active, err := q.HasFactor(ctx, c.ID)
		if err != nil {
			return err
		}
		if active {
			return ErrUnauthorized
		}
		return insert(ctx, q, c.ID, s)
	})
}

func (p postgresStore) Active(ctx context.Context, h [32]byte, now time.Time) (Credential, [32]byte, error) {
	a, err := db.New(p.pool).Active(ctx, db.ActiveParams{TokenHash: h[:], ExpiresAt: now})
	if err != nil {
		return Credential{}, [32]byte{}, lookupError(err)
	}
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, [32]byte(a.CsrfHash), nil
}

func (p postgresStore) Revoke(ctx context.Context, h [32]byte, now time.Time) error {
	return db.New(p.pool).Revoke(ctx, db.RevokeParams{TokenHash: h[:], AtTime: now})
}

func (p postgresStore) ReplacePassword(ctx context.Context, c Credential, h [32]byte, hash string, now time.Time) error {
	if c.PasswordHash == nil {
		return ErrUnauthorized
	}
	return p.locked(ctx, c, func(q *db.Queries) error {
		if _, err := q.LockSession(ctx, db.LockSessionParams{AccountID: c.ID, TokenHash: h[:], ExpiresAt: now}); err != nil {
			return lookupError(err)
		}
		return replacePassword(ctx, q, c.ID, hash, now)
	})
}

func replacePassword(ctx context.Context, q *db.Queries, id uuid.UUID, hash string, now time.Time) error {
	if err := q.ForgetReset(ctx, id); err != nil {
		return err
	}
	if err := q.Replace(ctx, db.ReplaceParams{ID: id, PasswordHash: &hash, UpdatedAt: now}); err != nil {
		return err
	}
	return q.RevokeAll(ctx, db.RevokeAllParams{AccountID: id, AtTime: now})
}

func (p postgresStore) StartChallenge(ctx context.Context, c Credential, h [32]byte, clock Clock, expiry time.Time) (bool, error) {
	active := false
	err := p.locked(ctx, c, func(q *db.Queries) error {
		e, err := q.LockFactor(ctx, c.ID)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil || !e.ConfirmedAt.Valid {
			return err
		}
		now := clock.Now().UTC()
		if c.PasswordHash == nil || !now.Before(expiry) {
			return ErrUnauthorized
		}
		digest := sha256.Sum256([]byte(*c.PasswordHash))
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		active = true
		return q.StartChallenge(ctx, db.StartChallengeParams{ID: id, EnrollmentID: e.ID, ChallengeHash: h[:], PasswordDigest: digest[:], ExpiresAt: expiry, CreatedAt: now})
	})
	return active, err
}

func (p postgresStore) ChallengeCredential(ctx context.Context, h [32]byte) (Credential, error) {
	a, err := db.New(p.pool).ChallengeAccount(ctx, h[:])
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) BeginEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, f SealedFactor, expiry time.Time) error {
	return p.locked(ctx, c, func(q *db.Queries) error {
		s, err := q.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
		if err != nil {
			return lookupError(err)
		}
		old, err := q.LockFactor(ctx, c.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now := clock.Now().UTC()
		if !now.Before(s.ExpiresAt) || !now.Before(expiry) {
			return ErrUnauthorized
		}
		if err == nil {
			if old.ConfirmedAt.Valid {
				return ErrConflict
			}
			if old.LockedUntil.Valid && now.Before(old.LockedUntil.Time) {
				return ErrLimited
			}
			if err = q.RetireFactor(ctx, db.RetireFactorParams{ID: old.ID, AtTime: now}); err != nil {
				return err
			}
		}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		return q.BeginFactor(ctx, db.BeginFactorParams{ID: id, AccountID: c.ID, SessionID: pgtype.UUID{Bytes: s.ID, Valid: true}, KeyVersion: f.Version, SecretCiphertext: f.Ciphertext, PendingExpiresAt: expiry, FailedAttempts: old.FailedAttempts, LockedUntil: old.LockedUntil, CreatedAt: now})
	})
}

type factorAttempt struct {
	deletion  bool
	deadline  time.Time
	challenge *[32]byte
	session   *Session
	hashes    [][32]byte
	verify    FactorVerifier
}

func (p postgresStore) ConfirmEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, hashes [][32]byte) error {
	if len(hashes) != 10 {
		return ErrInvalid
	}
	return p.attempt(ctx, c, h, clock, factorAttempt{hashes: hashes, verify: v})
}

func (p postgresStore) DisableEnrollment(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier) error {
	return p.attempt(ctx, c, h, clock, factorAttempt{verify: v})
}

func (p postgresStore) FinishChallenge(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, s Session) error {
	return p.attempt(ctx, c, h, clock, factorAttempt{session: &s, verify: v})
}

func (p postgresStore) attempt(ctx context.Context, c Credential, h [32]byte, clock Clock, a factorAttempt) error {
	// Return proof refusals only after the counter update commits.
	var refusal error
	err := p.locked(ctx, c, func(q *db.Queries) error {
		var s db.LockAuthorizerRow
		var ch db.LockChallengeRow
		var err error
		if a.session == nil {
			s, err = q.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
			if err != nil {
				return lookupError(err)
			}
		}
		if a.deletion {
			proof, err := checkDeletionProof(ctx, q, c, s, a.challenge)
			if err != nil {
				return err
			}
			a.deadline = proof.ExpiresAt
			if proof.Verified {
				now := clock.Now().UTC()
				if !now.Before(s.ExpiresAt) || a.challenge != nil && !now.Before(a.deadline) {
					return ErrUnauthorized
				}
				return disableAccount(ctx, q, c.ID, now)
			}
			if a.verify == nil {
				return ErrUnauthorized
			}
		}
		e, err := q.LockFactor(ctx, c.ID)
		if err != nil {
			return lookupError(err)
		}
		if a.session != nil {
			ch, err = q.LockChallenge(ctx, db.LockChallengeParams{EnrollmentID: e.ID, ChallengeHash: h[:]})
			if err != nil {
				return lookupError(err)
			}
			if err = checkBinding(ctx, q, c, ch.PasswordDigest); err != nil {
				return err
			}
		}
		now := clock.Now().UTC()
		if a.challenge != nil && !now.Before(a.deadline) {
			return ErrUnauthorized
		}
		if a.session == nil && !now.Before(s.ExpiresAt) || a.session != nil && (!now.Before(ch.ExpiresAt) || !now.Before(a.session.ExpiresAt)) {
			return ErrUnauthorized
		}
		if a.hashes != nil {
			if e.ConfirmedAt.Valid {
				return ErrConflict
			}
			if !e.SessionID.Valid || e.SessionID.Bytes != s.ID || !now.Before(e.PendingExpiresAt) {
				return ErrUnauthorized
			}
		} else if !e.ConfirmedAt.Valid {
			return ErrUnauthorized
		}
		if e.LockedUntil.Valid {
			if now.Before(e.LockedUntil.Time) {
				return ErrLimited
			}
			e.FailedAttempts = 0
		}
		step, recovery, err := a.verify(SealedFactor{e.KeyVersion, e.SecretCiphertext}, e.LastUsedStep, now)
		if err == nil {
			switch {
			case recovery == nil && step <= e.LastUsedStep, recovery != nil && a.hashes != nil:
				err = ErrUnauthorized
			case recovery != nil:
				step = e.LastUsedStep
				err = spendCode(ctx, q, e.ID, *recovery, now)
			}
		}
		if errors.Is(err, ErrUnauthorized) {
			refusal = ErrUnauthorized
			failures := e.FailedAttempts + 1
			var until pgtype.Timestamptz
			if failures >= 5 {
				until = pgtype.Timestamptz{Time: now.Add(15 * time.Minute), Valid: true}
				refusal = ErrLimited
			}
			return q.FailFactor(ctx, db.FailFactorParams{ID: e.ID, FailedAttempts: failures, LockedUntil: until, UpdatedAt: now})
		}
		if err != nil {
			return err
		}
		if err = q.AcceptFactor(ctx, db.AcceptFactorParams{ID: e.ID, LastUsedStep: step, UpdatedAt: now}); err != nil {
			return err
		}
		switch {
		case a.deletion:
			return disableAccount(ctx, q, c.ID, now)
		case a.session != nil:
			if err = q.ConsumeChallenge(ctx, db.ConsumeChallengeParams{ID: ch.ID, AtTime: now}); err != nil {
				return err
			}
			return insert(ctx, q, c.ID, *a.session)
		case a.hashes != nil:
			codes := db.SaveCodesParams{EnrollmentID: e.ID, CreatedAt: now}
			for _, hash := range a.hashes {
				id, err := uuid.NewV7()
				if err != nil {
					return err
				}
				codes.Ids = append(codes.Ids, id)
				codes.Hashes = append(codes.Hashes, hash[:])
			}
			if err = q.SaveCodes(ctx, codes); err != nil {
				return err
			}
			return q.RevokeOthers(ctx, db.RevokeOthersParams{AccountID: c.ID, ID: s.ID, AtTime: now})
		default:
			return q.RetireFactor(ctx, db.RetireFactorParams{ID: e.ID, AtTime: now})
		}
	})
	if err != nil {
		return err
	}
	return refusal
}

func spendCode(ctx context.Context, q *db.Queries, id uuid.UUID, h [32]byte, now time.Time) error {
	rows, err := q.UnusedCodes(ctx, id)
	if err != nil {
		return err
	}
	var match uuid.UUID
	for _, row := range rows {
		if subtle.ConstantTimeCompare(row.CodeHash, h[:]) == 1 {
			match = row.ID
		}
	}
	if match == uuid.Nil {
		return ErrUnauthorized
	}
	return q.SpendCode(ctx, db.SpendCodeParams{ID: match, AtTime: now})
}

func (p postgresStore) MailAddress(ctx context.Context, id uuid.UUID) (string, bool, error) {
	a, err := db.New(p.pool).MailAddress(ctx, id)
	return a.Email, a.Verified, lookupError(err)
}

func eligibleMail(ctx context.Context, q *db.Queries, c Credential, purpose MailPurpose) error {
	a, err := q.MailAddress(ctx, c.ID)
	if err != nil {
		return lookupError(err)
	}
	if purpose == Confirmation && !a.Verified || purpose == PasswordReset && a.Verified && c.PasswordHash != nil {
		return nil
	}
	return ErrUnauthorized
}

func (p postgresStore) IssueMail(ctx context.Context, c Credential, l MailLink, h [32]byte, clock Clock) error {
	return p.locked(ctx, c, func(q *db.Queries) error {
		if err := eligibleMail(ctx, q, c, l.Purpose); err != nil {
			return err
		}
		if l.Purpose == Confirmation {
			authorizer, err := q.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
			if err != nil {
				return lookupError(err)
			}
			if !clock.Now().Before(authorizer.ExpiresAt) {
				return ErrUnauthorized
			}
		}
		if !clock.Now().Before(l.ExpiresAt) {
			return ErrUnauthorized
		}
		return q.SaveMail(ctx, db.SaveMailParams{AccountID: c.ID, Purpose: string(l.Purpose), EmailKey: c.EmailKey, TokenHash: l.Digest[:], CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt})
	})
}

func (p postgresStore) MailCandidate(ctx context.Context, h [32]byte, purpose MailPurpose, now time.Time) (Credential, error) {
	a, err := db.New(p.pool).MailCandidate(ctx, db.MailCandidateParams{TokenHash: h[:], Purpose: string(purpose), ExpiresAt: now})
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) ForgetMail(ctx context.Context, h [32]byte) error {
	return db.New(p.pool).ForgetMail(ctx, h[:])
}

func (p postgresStore) RedeemMail(ctx context.Context, c Credential, h [32]byte, purpose MailPurpose, hash string, clock Clock) error {
	return p.locked(ctx, c, func(q *db.Queries) error {
		if err := eligibleMail(ctx, q, c, purpose); err != nil {
			return err
		}
		expiry, err := q.LockMail(ctx, db.LockMailParams{AccountID: c.ID, Purpose: string(purpose), TokenHash: h[:], EmailKey: c.EmailKey})
		if err != nil {
			return lookupError(err)
		}
		now := clock.Now().UTC()
		if !now.Before(expiry) {
			return ErrUnauthorized
		}
		if purpose == PasswordReset {
			if hash == "" {
				return ErrUnauthorized
			}
			if err := replacePassword(ctx, q, c.ID, hash, now); err != nil {
				return err
			}
			return revokeAccountKeys(ctx, q, c.ID, now)
		}
		if err := q.ForgetMail(ctx, h[:]); err != nil {
			return err
		}
		return q.VerifyAddress(ctx, db.VerifyAddressParams{ID: c.ID, UpdatedAt: now})
	})
}

// RevokeAccountAPIKeys locks the account and revokes its outstanding keys
// inside the caller's PostgreSQL transaction. Lock accounts before sessions.
// Retry the whole transaction on serialization failure (SQLSTATE 40001).
func RevokeAccountAPIKeys(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) error {
	q := db.New(tx)
	if _, err := q.LockKeyOwner(ctx, id); err != nil {
		return lookupError(err)
	}
	return revokeAccountKeys(ctx, q, id, now)
}

func revokeAccountKeys(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time) error {
	return q.RevokeAccountKeys(ctx, db.RevokeAccountKeysParams{AccountID: id, RevokedAt: pgtype.Timestamptz{Time: now, Valid: true}})
}

func (p postgresStore) SaveAPIKey(ctx context.Context, c Credential, h [32]byte, clock Clock, k APIKey, digest [32]byte, limit int) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, _ uuid.UUID, now time.Time) error {
		var expiry pgtype.Timestamptz
		if k.ExpiresAt != nil {
			if !now.Before(*k.ExpiresAt) {
				return ErrInvalid
			}
			expiry = pgtype.Timestamptz{Time: *k.ExpiresAt, Valid: true}
		}
		if limit > 0 {
			n, err := q.CountAPIKeys(ctx, c.ID)
			if err != nil {
				return err
			}
			if n >= int64(limit) {
				return ErrConflict
			}
		}
		return q.InsertAPIKey(ctx, db.InsertAPIKeyParams{ID: k.ID, AccountID: c.ID, Name: k.Name, Scope: k.Scope, CreatedAt: k.CreatedAt, TokenHash: digest[:], ExpiresAt: expiry})
	})
}

func optionalTime(t pgtype.Timestamptz) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time.UTC()
	return &v
}

func (p postgresStore) APIKeys(ctx context.Context, c Credential, h [32]byte, clock Clock, after uuid.UUID, limit int32) ([]APIKey, error) {
	var keys []APIKey
	err := p.manage(ctx, c, h, clock, func(q *db.Queries, _ uuid.UUID, _ time.Time) error {
		rows, err := q.ListAPIKeys(ctx, db.ListAPIKeysParams{AccountID: c.ID, FirstPage: after == uuid.Nil, CursorID: after, PageSize: limit})
		if err != nil {
			return err
		}
		for _, r := range rows {
			keys = append(keys, APIKey{r.ID, r.Name, r.Scope, r.CreatedAt.UTC(), r.UpdatedAt.UTC(), optionalTime(r.LastUsedAt), optionalTime(r.ExpiresAt)})
		}
		return nil
	})
	return keys, err
}

func (p postgresStore) RemoveAPIKey(ctx context.Context, c Credential, h [32]byte, clock Clock, id uuid.UUID) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, _ uuid.UUID, now time.Time) error {
		return q.RevokeAPIKey(ctx, db.RevokeAPIKeyParams{AccountID: c.ID, ID: id, RevokedAt: pgtype.Timestamptz{Time: now, Valid: true}})
	})
}

func (p postgresStore) APIKeyCandidate(ctx context.Context, digest [32]byte) (Account, APIKey, error) {
	r, err := db.New(p.pool).APIKeyCandidate(ctx, digest[:])
	return Account{r.AccountID, r.Email}, APIKey{r.ID, r.Name, r.Scope, r.CreatedAt.UTC(), r.UpdatedAt.UTC(), optionalTime(r.LastUsedAt), optionalTime(r.ExpiresAt)}, lookupError(err)
}

func (p postgresStore) UseAPIKey(ctx context.Context, a Account, k APIKey, digest [32]byte, now time.Time) error {
	n, err := db.New(p.pool).TouchAPIKey(ctx, db.TouchAPIKeyParams{Email: a.Email, ID: k.ID, AccountID: a.ID, TokenHash: digest[:], Scope: k.Scope, Used: now})
	if err == nil && n == 0 {
		return ErrUnauthorized
	}
	return err
}

func (p postgresStore) AcceptDeletion(ctx context.Context, c Credential, h [32]byte, clock Clock, challenge *[32]byte, v FactorVerifier) error {
	return p.attempt(ctx, c, h, clock, factorAttempt{deletion: true, challenge: challenge, verify: v})
}

// Verified means the first factor alone meets the current sign-in policy.
func checkDeletionProof(ctx context.Context, q *db.Queries, c Credential, s db.LockAuthorizerRow, challenge *[32]byte) (db.LockDeletionChallengeRow, error) {
	var proof db.LockDeletionChallengeRow
	if challenge != nil {
		var err error
		proof, err = q.LockDeletionChallenge(ctx, db.LockDeletionChallengeParams{ChallengeHash: challenge[:], AccountID: c.ID, SessionID: s.ID})
		if err != nil {
			return proof, lookupError(err)
		}
		if err = checkBinding(ctx, q, c, proof.CredentialDigest); err != nil {
			return proof, err
		}
	} else if c.PasswordHash == nil {
		return proof, ErrUnauthorized
	}
	enrolled, err := q.HasFactor(ctx, c.ID)
	if err != nil {
		return proof, err
	}
	proof.Verified = proof.Verified || !enrolled
	return proof, nil
}

func disableAccount(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time) error {
	if err := q.DisableAccount(ctx, db.DisableAccountParams{ID: id, UpdatedAt: now}); err != nil {
		return err
	}
	if err := q.RevokeAll(ctx, db.RevokeAllParams{AccountID: id, AtTime: now}); err != nil {
		return err
	}
	if err := revokeAccountKeys(ctx, q, id, now); err != nil {
		return err
	}
	owner := pgtype.UUID{Bytes: id, Valid: true}
	if err := q.EraseOidcAttempts(ctx, owner); err != nil {
		return err
	}
	if err := q.ErasePasskeyCeremonies(ctx, owner); err != nil {
		return err
	}
	for _, erase := range []func(context.Context, uuid.UUID) error{q.EraseDeletionChallenges, q.EraseTotpChallenges, q.EraseAccountMailTokens} {
		if err := erase(ctx, id); err != nil {
			return err
		}
	}
	return q.RequestDeletion(ctx, db.RequestDeletionParams{AccountID: id, RequestedAt: now})
}

func (p postgresStore) PendingDeletions(ctx context.Context, cursor *DeletionRequest, limit int32) ([]DeletionRequest, error) {
	params := db.PendingDeletionsParams{PageSize: limit, FirstPage: cursor == nil}
	if cursor != nil {
		params.AfterID = cursor.AccountID
		params.AfterTime = cursor.RequestedAt
	}
	rows, err := db.New(p.pool).PendingDeletions(ctx, params)
	if err != nil {
		return nil, err
	}
	requests := make([]DeletionRequest, len(rows))
	for i, r := range rows {
		requests[i] = DeletionRequest{r.AccountID, r.RequestedAt.UTC()}
	}
	return requests, nil
}

func (p postgresStore) CompleteDeletion(ctx context.Context, id uuid.UUID, now time.Time) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		marker, err := q.LockDeletion(ctx, id)
		if err != nil {
			return lookupError(err)
		}
		if marker.CompletedAt.Valid {
			return nil
		}
		if _, err = q.LockDeletedAccount(ctx, db.LockDeletedAccountParams{ID: id, RequestedAt: marker.RequestedAt}); err != nil {
			return lookupError(err)
		}
		for _, erase := range []func(context.Context, uuid.UUID) error{q.EraseTotpRecoveryCodes, q.EraseTotpEnrollments, q.ErasePasskeyCredentials, q.EraseOidcIdentities, q.EraseApiKeys, q.EraseSessions} {
			if err = erase(ctx, id); err != nil {
				return err
			}
		}
		n, err := q.EraseAccount(ctx, id)
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrUnauthorized
		}
		n, err = q.MarkCompleted(ctx, db.MarkCompletedParams{AccountID: id, CompletedAt: now})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrUnauthorized
		}
		return nil
	})
}

func (p postgresStore) VerifyDeletionPasskey(ctx context.Context, c Credential, h [32]byte, clock Clock, sid uuid.UUID, a PasskeyAttempt) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, id uuid.UUID, _ time.Time) error {
		if sid != id || a.ChallengeHash == nil {
			return ErrUnauthorized
		}
		k, err := verifyPasskey(ctx, q, c, clock, a, a.ExpiresAt)
		if err != nil {
			return err
		}
		digest := keyDigest(k.CredentialID, k.PublicKey, k.CreatedAt)
		return saveDeletionProof(ctx, q, clock, db.SaveDeletionChallengeParams{AccountID: c.ID, SessionID: id, ChallengeHash: a.ChallengeHash[:], CredentialDigest: digest[:], Verified: k.UvInitialized && a.Verified, ExpiresAt: a.ExpiresAt})
	})
}

func (p postgresStore) VerifyDeletionIdentity(ctx context.Context, c Credential, clock Clock, a OIDCAttempt, i Identity, h [32]byte) error {
	return p.locked(ctx, c, func(q *db.Queries) error {
		expiry, err := q.LockLinkSession(ctx, db.LockLinkSessionParams{AccountID: c.ID, ID: a.SessionID})
		if err != nil {
			return lookupError(err)
		}
		owner, err := q.IdentityOwner(ctx, db.IdentityOwnerParams{Issuer: i.Issuer, Subject: i.Subject})
		if err != nil {
			return lookupError(err)
		}
		if owner.ID != c.ID || c.ID != a.AccountID || owner.CreatedAt.After(a.CreatedAt) || !clock.Now().Before(expiry) {
			return ErrUnauthorized
		}
		digest := identityDigest(i, owner.CreatedAt)
		return saveDeletionProof(ctx, q, clock, db.SaveDeletionChallengeParams{AccountID: c.ID, SessionID: a.SessionID, ChallengeHash: h[:], CredentialDigest: digest[:], ExpiresAt: a.ExpiresAt})
	})
}

func saveDeletionProof(ctx context.Context, q *db.Queries, clock Clock, proof db.SaveDeletionChallengeParams) error {
	now := clock.Now()
	if !now.Before(proof.ExpiresAt) {
		return ErrUnauthorized
	}
	if err := q.PruneDeletionChallenges(ctx, now); err != nil {
		return err
	}
	return q.SaveDeletionChallenge(ctx, proof)
}
