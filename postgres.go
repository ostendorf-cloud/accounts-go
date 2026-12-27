// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"time"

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
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		if _, err := q.LockAccount(ctx, db.LockAccountParams{ID: c.ID, PasswordHash: c.PasswordHash}); err != nil {
			return lookupError(err)
		}
		return fn(q)
	})
}

func (p postgresStore) Issue(ctx context.Context, c Credential, s Session) error {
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
	return p.locked(ctx, c, func(q *db.Queries) error {
		if _, err := q.LockSession(ctx, db.LockSessionParams{AccountID: c.ID, TokenHash: h[:], ExpiresAt: now}); err != nil {
			return lookupError(err)
		}
		if err := q.Replace(ctx, db.ReplaceParams{ID: c.ID, PasswordHash: &hash, UpdatedAt: now}); err != nil {
			return err
		}
		return q.RevokeAll(ctx, db.RevokeAllParams{AccountID: c.ID, AtTime: now})
	})
}
