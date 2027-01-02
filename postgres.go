// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

// PostgresConfig selects one installation. The zero value uses accounts_go.
type PostgresConfig struct{ Schema string }

type postgresStore struct {
	pool interface {
		db.DBTX
		Begin(context.Context) (pgx.Tx, error)
		BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
	}
	schema db.Schema
}

// NewPostgres returns a public store. The caller owns the pool and migration schedule.
func NewPostgres(pool *pgxpool.Pool) Store { return postgresStore{pool, db.Public} }

// NewPostgres validates the schema without opening a connection.
func (c PostgresConfig) NewPostgres(pool *pgxpool.Pool) (Store, error) {
	schema, err := db.Resolve(c.Schema)
	if err != nil {
		return nil, err
	}
	return postgresStore{pool, schema}, nil
}

// Migrate applies outstanding library migrations in public.
func Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	return db.Public.Migrate(ctx, pool, false)
}

// Migrate creates the dedicated schema and applies outstanding migrations.
func (c PostgresConfig) Migrate(ctx context.Context, pool *pgxpool.Pool) error {
	schema, err := db.Resolve(c.Schema)
	if err != nil {
		return err
	}
	return schema.Migrate(ctx, pool, false)
}

// Rollback reverses one public migration. Stop account traffic first.
func Rollback(ctx context.Context, pool *pgxpool.Pool) error {
	return db.Public.Migrate(ctx, pool, true)
}

// Rollback reverses one migration in the selected schema. Stop account traffic first.
func (c PostgresConfig) Rollback(ctx context.Context, pool *pgxpool.Pool) error {
	schema, err := db.Resolve(c.Schema)
	if err != nil {
		return err
	}
	return schema.Migrate(ctx, pool, true)
}

func lookupError(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrUnauthorized
	}
	return err
}

func insert(ctx context.Context, q *db.Queries, id uuid.UUID, s Session) error {
	if err := q.CreateSession(ctx, db.CreateSessionParams{ID: s.ID, AccountID: id, TokenHash: s.TokenHash[:], CsrfHash: s.CSRFHash[:], CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt}); err != nil {
		return err
	}
	return saveAuthorization(ctx, q, db.SaveAuthorizationParams{Stage: "session", Operation: "session", AccountID: id, SessionID: s.ID, CreatedAt: s.CreatedAt, ExpiresAt: s.ExpiresAt})
}

func (p postgresStore) Create(ctx context.Context, c Credential, s Session) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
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
	a, err := p.schema.Queries(p.pool).Find(ctx, key)
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) locked(ctx context.Context, c Credential, fn func(*db.Queries) error) error {
	return p.lockedTx(ctx, c, func(_ pgx.Tx, q *db.Queries) error { return fn(q) })
}

func (p postgresStore) lockedTx(ctx context.Context, c Credential, fn func(pgx.Tx, *db.Queries) error) error {
	// Read dependent rows with a fresh snapshot after waiting for the owner.
	return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		if _, err := q.LockAccount(ctx, db.LockAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, PasswordHash: c.PasswordHash}); err != nil {
			return lookupError(err)
		}
		return fn(tx, q)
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
	a, err := p.schema.Queries(p.pool).Active(ctx, db.ActiveParams{TokenHash: h[:], ExpiresAt: now})
	if err != nil {
		return Credential{}, [32]byte{}, lookupError(err)
	}
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, [32]byte(a.CsrfHash), nil
}

func (p postgresStore) Revoke(ctx context.Context, h [32]byte, now time.Time) error {
	return p.schema.Queries(p.pool).Revoke(ctx, db.RevokeParams{TokenHash: h[:], AtTime: now})
}

func (p postgresStore) ReplacePassword(ctx context.Context, c Credential, h [32]byte, hash string, clock Clock, a Authorization) error {
	return p.change(ctx, c, h, clock, ChangePassword, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		return replacePassword(ctx, q, c.ID, hash, r.CreatedAt)
	})
}

func replacePassword(ctx context.Context, q *db.Queries, id uuid.UUID, hash string, now time.Time) error {
	if err := eraseChallenges(ctx, q, id); err != nil {
		return err
	}
	if err := q.InvalidatePending(ctx, db.InvalidatePendingParams{AccountID: id, UpdatedAt: now, IncludeSessions: true}); err != nil {
		return err
	}
	if err := q.ForgetReset(ctx, id); err != nil {
		return err
	}
	if err := q.ForgetDeletion(ctx, id); err != nil {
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
	a, err := p.schema.Queries(p.pool).ChallengeAccount(ctx, h[:])
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

type factorAttempt struct {
	acceptsImport func(string, string) bool
	policy        SignInPolicy
	// check and settle are set only for a deletion request.
	check  func(context.Context, pgx.Tx) error
	settle func(*db.Queries, time.Time) error
	// A positive maxAge replaces explicit deletion proof with a recent sign-in.
	maxAge    time.Duration
	factors   FirstFactors
	deadline  time.Time
	challenge *[32]byte
	session   *Session
	verify    FactorVerifier
}

func (p postgresStore) FinishChallenge(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, s Session, policy SignInPolicy) error {
	return p.attempt(ctx, c, h, clock, factorAttempt{policy: policy, session: &s, verify: v})
}

func (p postgresStore) FinishMicrosoftChallenge(ctx context.Context, c Credential, h [32]byte, clock Clock, v FactorVerifier, s Session, policy SignInPolicy, accept func(string, string) bool) error {
	return p.attempt(ctx, c, h, clock, factorAttempt{policy: policy, session: &s, verify: v, acceptsImport: accept})
}

func (p postgresStore) attempt(ctx context.Context, c Credential, h [32]byte, clock Clock, a factorAttempt) error {
	// Return proof refusals only after the counter update commits.
	var refusal error
	err := p.lockedTx(ctx, c, func(tx pgx.Tx, q *db.Queries) error {
		var s db.LockAuthorizerRow
		var ch db.LockChallengeRow
		var reservation db.MicrosoftIdentityImport
		var err error
		if a.session == nil {
			s, err = q.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
			if err != nil {
				return lookupError(err)
			}
		}
		live := func(now time.Time) bool {
			return now.Before(s.ExpiresAt) && (a.challenge == nil || now.Before(a.deadline))
		}
		settle := func() error {
			if err := a.check(ctx, tx); err != nil {
				return err
			}
			// The check can wait for locks of the app.
			now := clock.Now().UTC()
			if !live(now) {
				return ErrUnauthorized
			}
			if a.maxAge > 0 {
				if err := requireRecentSignIn(ctx, q, c.ID, s.ID, now, a.maxAge); err != nil {
					return err
				}
			}
			return a.settle(q, now)
		}
		// checkDeletionProof takes a nil challenge for a verified password.
		if a.settle != nil && a.maxAge > 0 {
			now := clock.Now().UTC()
			if !live(now) {
				return ErrUnauthorized
			}
			if err := recentDeletion(ctx, q, c, s.ID, now, a); err != nil {
				return err
			}
			return settle()
		}
		if a.settle != nil {
			proof, err := checkDeletionProof(ctx, q, c, s, a.challenge)
			if err != nil {
				return err
			}
			a.deadline = proof.ExpiresAt
			if proof.Verified {
				if !live(clock.Now()) {
					return ErrUnauthorized
				}
				return settle()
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
			reservation, err = q.PendingMicrosoftImport(ctx, db.PendingMicrosoftImportParams{AccountID: c.ID, ChallengeID: pgtype.UUID{Bytes: ch.ID, Valid: true}})
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				if err = checkLoginBinding(ctx, q, c, ch.PasswordDigest, a.policy); err != nil {
					return err
				}
			case err != nil:
				return err
			default:
				if a.acceptsImport == nil || reservation.Issuer == nil || !a.acceptsImport(reservation.ClientID, *reservation.Issuer) || importDigest(reservation, *reservation.Issuer) != [32]byte(ch.PasswordDigest) {
					return ErrUnauthorized
				}
			}
		}
		now := clock.Now().UTC()
		if a.challenge != nil && !now.Before(a.deadline) {
			return ErrUnauthorized
		}
		if a.session == nil && !now.Before(s.ExpiresAt) || a.session != nil && (!now.Before(ch.ExpiresAt) || !now.Before(a.session.ExpiresAt)) {
			return ErrUnauthorized
		}
		if !e.ConfirmedAt.Valid {
			return ErrUnauthorized
		}
		if err = verifyFactor(ctx, q, e, now, a.verify, &refusal); err != nil || refusal != nil {
			return err
		}
		if a.settle != nil {
			return settle()
		}
		if reservation.Issuer != nil {
			if err = convertImport(ctx, q, reservation, *reservation.Issuer); err != nil {
				return err
			}
		}
		if err = q.ConsumeChallenge(ctx, db.ConsumeChallengeParams{ID: ch.ID, AtTime: now}); err != nil {
			return err
		}
		if err = q.MoveInvitationBinding(ctx, db.MoveInvitationBindingParams{Previous: h[:], Replacement: a.session.TokenHash[:], AtTime: now}); err != nil {
			return err
		}
		return insert(ctx, q, c.ID, *a.session)
	})
	if err != nil {
		return err
	}
	return refusal
}

func verifyFactor(ctx context.Context, q *db.Queries, e db.LockFactorRow, now time.Time, verify FactorVerifier, refusal *error) error {
	if e.LockedUntil.Valid {
		if now.Before(e.LockedUntil.Time) {
			return ErrLimited
		}
		e.FailedAttempts = 0
	}
	step, recovery, err := verify(SealedFactor{e.KeyVersion, e.SecretCiphertext}, e.LastUsedStep, now)
	if err == nil {
		switch {
		case recovery == nil && step <= e.LastUsedStep:
			err = ErrUnauthorized
		case recovery != nil:
			step = e.LastUsedStep
			err = spendCode(ctx, q, e.ID, *recovery, now)
		}
	}
	if errors.Is(err, ErrUnauthorized) {
		failures, until := failedFactor(now, e.FailedAttempts, refusal)
		return q.FailFactor(ctx, db.FailFactorParams{ID: e.ID, FailedAttempts: failures, LockedUntil: until, UpdatedAt: now})
	}
	if err != nil {
		return err
	}
	return q.AcceptFactor(ctx, db.AcceptFactorParams{ID: e.ID, LastUsedStep: step, UpdatedAt: now})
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
	a, err := p.schema.Queries(p.pool).MailAddress(ctx, id)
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
		return saveMail(ctx, q, c, l)
	})
}

func saveMail(ctx context.Context, q *db.Queries, c Credential, l MailLink) error {
	return q.SaveMail(ctx, db.SaveMailParams{AccountID: c.ID, Purpose: string(l.Purpose), EmailKey: c.EmailKey, TokenHash: l.Digest[:], CreatedAt: l.CreatedAt, ExpiresAt: l.ExpiresAt})
}

func (p postgresStore) MailCandidate(ctx context.Context, h [32]byte, purpose MailPurpose, now time.Time) (Credential, error) {
	a, err := p.schema.Queries(p.pool).MailCandidate(ctx, db.MailCandidateParams{TokenHash: h[:], Purpose: string(purpose), ExpiresAt: now})
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) ForgetMail(ctx context.Context, h [32]byte) error {
	return p.schema.Queries(p.pool).ForgetMail(ctx, h[:])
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
		// A link from an earlier verification must not outlive a changed address.
		if err := q.ForgetDeletion(ctx, c.ID); err != nil {
			return err
		}
		return q.VerifyAddress(ctx, db.VerifyAddressParams{ID: c.ID, UpdatedAt: now})
	})
}

// RevokeAccountAPIKeys locks the account and revokes its outstanding keys
// inside the caller's PostgreSQL transaction. Lock accounts before sessions.
// Retry the whole transaction on serialization failure (SQLSTATE 40001).
func RevokeAccountAPIKeys(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) error {
	return PostgresConfig{Schema: "public"}.RevokeAccountAPIKeys(ctx, tx, id, now)
}

// RevokeAccountAPIKeys locks the selected account inside the caller's transaction.
// Lock accounts before sessions and retry the transaction on SQLSTATE 40001.
func (c PostgresConfig) RevokeAccountAPIKeys(ctx context.Context, tx pgx.Tx, id uuid.UUID, now time.Time) error {
	schema, err := db.Resolve(c.Schema)
	if err != nil {
		return err
	}
	q := schema.Queries(tx)

	if _, err := q.LockKeyOwner(ctx, id); err != nil {
		return lookupError(err)
	}
	return revokeAccountKeys(ctx, q, id, now)
}

func revokeAccountKeys(ctx context.Context, q *db.Queries, id uuid.UUID, now time.Time) error {
	return q.RevokeAccountKeys(ctx, db.RevokeAccountKeysParams{AccountID: id, RevokedAt: pgtype.Timestamptz{Time: now, Valid: true}})
}

func (p postgresStore) SaveAPIKey(ctx context.Context, c Credential, h [32]byte, clock Clock, k APIKey, digest [32]byte, limit int, a Authorization) error {
	return p.change(ctx, c, h, clock, CreateAPIKey, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		now := r.CreatedAt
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
	r, err := p.schema.Queries(p.pool).APIKeyCandidate(ctx, digest[:])
	return Account{r.AccountID, r.Email}, APIKey{r.ID, r.Name, r.Scope, r.CreatedAt.UTC(), r.UpdatedAt.UTC(), optionalTime(r.LastUsedAt), optionalTime(r.ExpiresAt)}, lookupError(err)
}

func (p postgresStore) UseAPIKey(ctx context.Context, a Account, k APIKey, digest [32]byte, now time.Time) error {
	n, err := p.schema.Queries(p.pool).TouchAPIKey(ctx, db.TouchAPIKeyParams{Email: a.Email, ID: k.ID, AccountID: a.ID, TokenHash: digest[:], Scope: k.Scope, Used: now})
	if err == nil && n == 0 {
		return ErrUnauthorized
	}
	return err
}

var _ RecentDeletionStore = postgresStore{}

func (postgresStore) SupportsRecentDeletion() {}

func (v DeletionIntent) valid() bool {
	proofs := 0
	for _, supplied := range []bool{v.Password, v.Challenge != nil, v.MaxAge > 0} {
		if supplied {
			proofs++
		}
	}
	return proofs == 1 && v.MaxAge >= 0 && (v.MaxAge == 0 || v.Factor == nil)
}

// recentDeletion admits only accounts that cannot supply explicit proof.
func recentDeletion(ctx context.Context, q *db.Queries, c Credential, sid uuid.UUID, now time.Time, a factorAttempt) error {
	f := a.factors
	f.EmailSignIn = false
	state, err := available(ctx, q, c.ID, c.PasswordHash, f, now)
	if err != nil {
		return err
	}
	if state.PasswordSet || state.Remains(false) {
		return ErrInvalid
	}
	return requireRecentSignIn(ctx, q, c.ID, sid, now, a.maxAge)
}

func (p postgresStore) RequestDeletion(ctx context.Context, c Credential, h [32]byte, clock Clock, v DeletionIntent) (bool, error) {
	if !v.valid() {
		return false, ErrInvalid
	}
	confirm := false
	err := p.attempt(ctx, c, h, clock, factorAttempt{
		challenge: v.Challenge, verify: v.Factor, maxAge: v.MaxAge, factors: v.FirstFactors,
		check: func(ctx context.Context, tx pgx.Tx) error { return v.Check(ctx, tx, c.ID) },
		settle: func(q *db.Queries, now time.Time) error {
			a, err := q.MailAddress(ctx, c.ID)
			if err != nil {
				return lookupError(err)
			}
			required := v.Link != nil && a.Verified
			if expected := v.ExpectedEmailConfirmationRequired; expected != nil && *expected != required {
				return ErrConflict
			}
			if !required {
				// Only the emailed link may disable an account without explicit proof.
				if v.MaxAge > 0 {
					return ErrInvalid
				}
				return disableAccount(ctx, q, c.ID, now)
			}
			if v.Link.Purpose != DeletionConfirmation || !now.Before(v.Link.ExpiresAt) {
				return ErrUnauthorized
			}
			if v.Challenge != nil {
				if err := q.ConsumeDeletionChallenge(ctx, v.Challenge[:]); err != nil {
					return err
				}
			}
			confirm = true
			return saveMail(ctx, q, c, *v.Link)
		},
	})
	return confirm && err == nil, err
}

func (p postgresStore) DeletionState(ctx context.Context, id uuid.UUID, now time.Time) (bool, bool, error) {
	r, err := p.schema.Queries(p.pool).DeletionStatus(ctx, db.DeletionStatusParams{ID: id, AtTime: now})
	return r.Verified, r.Pending, lookupError(err)
}

func (p postgresStore) WithdrawDeletion(ctx context.Context, c Credential, h [32]byte, clock Clock) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, _ uuid.UUID, _ time.Time) error {
		return q.ForgetDeletion(ctx, c.ID)
	})
}

func (p postgresStore) DeletionCandidate(ctx context.Context, h [32]byte, now time.Time) (Credential, time.Time, error) {
	r, err := p.schema.Queries(p.pool).DeletionCandidate(ctx, db.DeletionCandidateParams{TokenHash: h[:], AtTime: now})
	return Credential{Account{r.ID, r.Email}, r.EmailKey, r.PasswordHash}, r.ExpiresAt, lookupError(err)
}

func (p postgresStore) ConfirmDeletion(ctx context.Context, c Credential, h [32]byte, clock Clock, check DeletionCheck) error {
	return p.lockedTx(ctx, c, func(tx pgx.Tx, q *db.Queries) error {
		live := func() (time.Time, error) {
			a, err := q.MailAddress(ctx, c.ID)
			if err != nil {
				return time.Time{}, lookupError(err)
			}
			expiry, err := q.LockMail(ctx, db.LockMailParams{AccountID: c.ID, Purpose: string(DeletionConfirmation), EmailKey: c.EmailKey, TokenHash: h[:]})
			if err != nil {
				return time.Time{}, lookupError(err)
			}
			now := clock.Now().UTC()
			if !a.Verified || a.Email != c.Email || !now.Before(expiry) {
				return time.Time{}, ErrUnauthorized
			}
			return now, nil
		}
		if _, err := live(); err != nil {
			return err
		}
		if err := check(ctx, tx, c.ID); err != nil {
			return err
		}
		// The check can wait for locks of the app.
		now, err := live()
		if err != nil {
			return err
		}
		return disableAccount(ctx, q, c.ID, now)
	})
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
	owner := pgtype.UUID{Bytes: id, Valid: true}
	if err := q.WithdrawIssued(ctx, db.WithdrawIssuedParams{IssuerID: owner, AtTime: now}); err != nil {
		return err
	}
	if err := q.EraseAccountBindings(ctx, id); err != nil {
		return err
	}
	if err := q.ClearAuthorizations(ctx, id); err != nil {
		return err
	}
	if err := q.DisableAccount(ctx, db.DisableAccountParams{ID: id, UpdatedAt: now}); err != nil {
		return err
	}
	if err := q.RevokeAll(ctx, db.RevokeAllParams{AccountID: id, AtTime: now}); err != nil {
		return err
	}
	if err := revokeAccountKeys(ctx, q, id, now); err != nil {
		return err
	}
	if err := q.EraseReturns(ctx, owner); err != nil {
		return err
	}
	if err := q.EraseOidcAttempts(ctx, owner); err != nil {
		return err
	}
	if err := q.ErasePasskeyCeremonies(ctx, owner); err != nil {
		return err
	}
	for _, erase := range []func(context.Context, uuid.UUID) error{q.ClearEmailChallenges, q.ClearMicrosoftChallenges, q.EraseDeletionChallenges, q.EraseTotpChallenges, q.EraseAccountMailTokens} {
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
	rows, err := p.schema.Queries(p.pool).PendingDeletions(ctx, params)
	if err != nil {
		return nil, err
	}
	requests := make([]DeletionRequest, len(rows))
	for i, r := range rows {
		requests[i] = DeletionRequest{r.AccountID, r.RequestedAt.UTC()}
	}
	return requests, nil
}

func (p postgresStore) CompleteDeletion(ctx context.Context, id uuid.UUID, now time.Time) (string, error) {
	recipient := ""
	abandoned := false
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		marker, err := q.LockDeletion(ctx, id)
		if err != nil {
			return lookupError(err)
		}
		if marker.CompletedAt.Valid {
			return nil
		}
		a, err := q.LockDeletedAccount(ctx, db.LockDeletedAccountParams{ID: id, RequestedAt: marker.RequestedAt})
		if err != nil {
			return lookupError(err)
		}
		if now.Before(marker.RequestedAt.Add(appleRetryWindow)) {
			remaining, err := q.HasAppleTokens(ctx, id)
			if err != nil {
				return err
			}
			if remaining {
				return errors.New("pending Apple revocation")
			}
		} else {
			count, err := q.EraseAppleTokens(ctx, id)
			if err != nil {
				return err
			}
			abandoned = count > 0
		}
		if a.Verified {
			recipient = a.Email
		}
		for _, erase := range []func(context.Context, uuid.UUID) error{q.EraseAddressed, q.EraseTotpRecoveryCodes, q.DisableEmailPolicy, q.EraseTotpEnrollments, q.ErasePasskeyCredentials, q.EraseOidcIdentities, q.EraseApiKeys, q.EraseSessions} {
			if err = erase(ctx, id); err != nil {
				return err
			}
		}
		// Scoped invitations stay. The foreign key clears their issuer.
		if err = q.EraseIssuedUnscoped(ctx, pgtype.UUID{Bytes: id, Valid: true}); err != nil {
			return err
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
	if err != nil {
		return "", err
	}
	if abandoned {
		return recipient, ErrAppleRevocationAbandoned
	}
	return recipient, nil
}

func (p postgresStore) VerifyDeletionPasskey(ctx context.Context, c Credential, h [32]byte, clock Clock, sid uuid.UUID, a PasskeyAttempt) error {
	return p.verifyAssertion(ctx, c, h, clock, sid, a, nil)
}

func (p postgresStore) VerifyCredentialPasskey(ctx context.Context, c Credential, h [32]byte, clock Clock, state Ceremony, a PasskeyAttempt) error {
	return p.verifyAssertion(ctx, c, h, clock, state.SessionID, a, &state.Binding)
}

func (p postgresStore) verifyAssertion(ctx context.Context, c Credential, h [32]byte, clock Clock, sid uuid.UUID, a PasskeyAttempt, binding *[32]byte) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, id uuid.UUID, _ time.Time) error {
		if sid != id || a.ChallengeHash == nil {
			return ErrUnauthorized
		}
		k, err := verifyPasskey(ctx, q, c, clock, a, a.ExpiresAt)
		if err != nil {
			return err
		}
		digest := keyDigest(k.CredentialID, k.PublicKey, k.CreatedAt)
		proof := db.SaveDeletionChallengeParams{AccountID: c.ID, SessionID: id, ChallengeHash: a.ChallengeHash[:], CredentialDigest: digest[:], Verified: k.UvInitialized && a.Verified, ExpiresAt: a.ExpiresAt}
		if binding != nil {
			return saveCredentialProof(ctx, q, c, clock, *binding, proof)
		}
		return saveDeletionProof(ctx, q, clock, proof)
	})
}

func (p postgresStore) VerifyDeletionIdentity(ctx context.Context, c Credential, clock Clock, a OIDCAttempt, i Identity, h [32]byte) error {
	return p.verifyIdentity(ctx, c, clock, a, i, h, nil)
}

func (p postgresStore) VerifyCredentialIdentity(ctx context.Context, c Credential, clock Clock, a OIDCAttempt, i Identity, h [32]byte) error {
	return p.verifyIdentity(ctx, c, clock, a, i, h, &a.State)
}

func (p postgresStore) verifyIdentity(ctx context.Context, c Credential, clock Clock, a OIDCAttempt, i Identity, h [32]byte, binding *[32]byte) error {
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
		proof := db.SaveDeletionChallengeParams{AccountID: c.ID, SessionID: a.SessionID, ChallengeHash: h[:], CredentialDigest: digest[:], ExpiresAt: a.ExpiresAt}
		if binding != nil {
			return saveCredentialProof(ctx, q, c, clock, *binding, proof)
		}
		return saveDeletionProof(ctx, q, clock, proof)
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

func (p postgresStore) ActiveSession(ctx context.Context, h [32]byte, now, after time.Time) (Credential, [32]byte, time.Time, error) {
	a, err := p.schema.Queries(p.pool).ActiveSession(ctx, db.ActiveSessionParams{TokenHash: h[:], ExpiresAt: now, IdleAfter: after})
	if err != nil {
		return Credential{}, [32]byte{}, time.Time{}, lookupError(err)
	}
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, [32]byte(a.CsrfHash), a.LastUse, nil
}

func (p postgresStore) TouchSession(ctx context.Context, h [32]byte, now, after time.Time) error {
	n, err := p.schema.Queries(p.pool).TouchSession(ctx, db.TouchSessionParams{TokenHash: h[:], AtTime: now, IdleAfter: after})
	if err == nil && n == 0 {
		return ErrUnauthorized
	}
	return err
}

func (p postgresStore) DeleteAsOperator(ctx context.Context, id uuid.UUID, clock Clock, check DeletionCheck) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		_, err := q.LockActiveAccount(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			requested, err := q.DeletionRequested(ctx, id)
			if err == nil && !requested {
				return ErrUnauthorized
			}
			return err
		}
		if err != nil {
			return err
		}
		if err = check(ctx, tx, id); err != nil {
			return err
		}
		return disableAccount(ctx, q, id, clock.Now().UTC())
	})
}

func (p postgresStore) SessionSnapshot(ctx context.Context, id uuid.UUID, h [32]byte, clock Clock, idle time.Duration, limit int32, after []byte) (SessionPage, error) {
	page := SessionPage{Items: []SessionInfo{}}
	err := pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		now := clock.Now()
		arg := db.SessionPageParams{AccountID: id, ExpiresAt: now, Caller: h[:], FirstPage: len(after) == 0, PageSize: limit + 1}
		if idle > 0 {
			arg.IdleAfter = now.Add(-idle)
		}
		caller, err := q.ActiveSession(ctx, db.ActiveSessionParams{TokenHash: h[:], ExpiresAt: now, IdleAfter: arg.IdleAfter})
		if err != nil {
			return lookupError(err)
		}
		if caller.ID != id {
			return ErrUnauthorized
		}
		if !arg.FirstPage {
			boundary, err := q.SessionCursor(ctx, db.SessionCursorParams{AccountID: id, Continuation: after})
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalid
			}
			if err != nil {
				return err
			}
			arg.BeforeTime, arg.BeforeID = boundary.CreatedAt, boundary.ID
		}
		rows, err := q.SessionPage(ctx, arg)
		if err != nil {
			return err
		}
		if len(rows) > int(limit) {
			rows = rows[:limit]
			page.NextCursor = hex.EncodeToString(rows[limit-1].Continuation)
		}
		for _, r := range rows {
			page.Items = append(page.Items, SessionInfo{CreatedAt: r.CreatedAt.UTC(), LastUsedAt: r.LastUse.UTC(), ExpiresAt: r.ExpiresAt.UTC(), Current: r.IsCurrent})
		}
		return nil
	})
	return page, err
}

func (p postgresStore) RevokeSessions(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration) error {
	return p.manageLive(ctx, c, h, clock, idle, func(q *db.Queries, _ uuid.UUID, now time.Time) error {
		return q.RevokeAll(ctx, db.RevokeAllParams{AccountID: c.ID, AtTime: now})
	})
}

func (p postgresStore) RevokeOtherSessions(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration) error {
	return p.manageLive(ctx, c, h, clock, idle, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
		return q.RevokeOthers(ctx, db.RevokeOthersParams{AccountID: c.ID, ID: sid, AtTime: now})
	})
}

func (p postgresStore) manageLive(ctx context.Context, c Credential, h [32]byte, clock Clock, idle time.Duration, fn func(*db.Queries, uuid.UUID, time.Time) error) error {
	return p.manage(ctx, c, h, clock, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
		if idle > 0 {
			if _, err := q.ActiveSession(ctx, db.ActiveSessionParams{TokenHash: h[:], ExpiresAt: now, IdleAfter: now.Add(-idle)}); err != nil {
				return lookupError(err)
			}
		}
		return fn(q, sid, now)
	})
}
