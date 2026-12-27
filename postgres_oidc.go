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

func (p postgresStore) SaveAttempt(ctx context.Context, a OIDCAttempt, c Credential, h [32]byte, clock Clock, op CredentialOperation, auth Authorization) error {
	q := db.New(p.pool)
	if err := q.PruneOIDC(ctx, a.CreatedAt); err != nil {
		return err
	}
	params := db.SaveOIDCParams{StateHash: a.State[:], BrowserHash: a.Browser[:], NonceHash: a.Nonce[:], ConfigHash: a.Config[:], ProviderID: a.Provider, Issuer: a.Issuer, ClientID: a.ClientID, RedirectUri: a.RedirectURI, Kind: a.Kind, Method: a.Method, Verifier: a.Verifier, CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt}
	if a.Kind == "login" {
		return q.SaveOIDC(ctx, params)
	}
	return p.start(ctx, c, h, clock, a.Kind, op, auth, a.State, a.ExpiresAt, func(q *db.Queries, id uuid.UUID) error {
		params.AccountID = pgtype.UUID{Bytes: c.ID, Valid: true}
		params.SessionID = pgtype.UUID{Bytes: id, Valid: true}
		return q.SaveOIDC(ctx, params)
	})
}

func (p postgresStore) TakeAttempt(ctx context.Context, id string, state, browser [32]byte, now time.Time) (OIDCAttempt, error) {
	r, err := db.New(p.pool).ConsumeOIDC(ctx, db.ConsumeOIDCParams{StateHash: state[:], BrowserHash: browser[:], ProviderID: id, ExpiresAt: now})
	if err != nil {
		return OIDCAttempt{}, lookupError(err)
	}
	return OIDCAttempt{State: state, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Provider: id, Issuer: r.Issuer, ClientID: r.ClientID, RedirectURI: r.RedirectUri, Config: [32]byte(r.ConfigHash), Nonce: [32]byte(r.NonceHash), Kind: r.Kind, Method: r.Method, Verifier: r.Verifier, AccountID: r.AccountID.Bytes, SessionID: r.SessionID.Bytes}, nil
}

func (p postgresStore) Owner(ctx context.Context, i Identity) (Credential, error) {
	a, err := db.New(p.pool).IdentityOwner(ctx, db.IdentityOwnerParams{Issuer: i.Issuer, Subject: i.Subject})
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) LinkTarget(ctx context.Context, id uuid.UUID) (Credential, error) {
	a, err := db.New(p.pool).LinkTarget(ctx, id)
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func attach(ctx context.Context, q *db.Queries, id uuid.UUID, i Identity, now time.Time) error {
	n, err := q.AttachIdentity(ctx, db.AttachIdentityParams{Issuer: i.Issuer, Subject: i.Subject, AccountID: id, CreatedAt: now})
	if err == nil && n == 0 {
		return ErrUnauthorized
	}
	return err
}

func (p postgresStore) LinkIdentity(ctx context.Context, c Credential, a OIDCAttempt, i Identity, clock Clock) error {
	sid := a.SessionID
	return p.locked(ctx, c, func(q *db.Queries) error {
		expiry, err := q.LockLinkSession(ctx, db.LockLinkSessionParams{ID: sid, AccountID: c.ID})
		if err != nil {
			return lookupError(err)
		}
		now := clock.Now()
		if !now.Before(expiry) {
			return ErrUnauthorized
		}
		if err = complete(ctx, q, c, sid, LinkOIDC, a.State, now); err != nil {
			return err
		}
		return attach(ctx, q, c.ID, i, now)
	})
}

func (p postgresStore) CreateIdentity(ctx context.Context, c Credential, i Identity, s Session) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := db.New(tx)
		n, err := q.CreateAccount(ctx, db.CreateAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, CreatedAt: s.CreatedAt})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrUnauthorized
		}
		if err = attach(ctx, q, c.ID, i, s.CreatedAt); err != nil {
			return err
		}
		return insert(ctx, q, c.ID, s)
	})
}

func identityDigest(i Identity, at time.Time) [32]byte {
	return sha256.Sum256([]byte("oidc\x00" + i.Issuer + "\x00" + i.Subject + "\x00" + at.UTC().Format(time.RFC3339Nano)))
}

func (p postgresStore) LoginIdentity(ctx context.Context, c Credential, i Identity, clock Clock, h *[32]byte, s Session) (bool, error) {
	pending := false
	err := p.locked(ctx, c, func(q *db.Queries) error {
		owner, err := q.IdentityOwner(ctx, db.IdentityOwnerParams{Issuer: i.Issuer, Subject: i.Subject})
		if err != nil {
			return lookupError(err)
		}
		if owner.ID != c.ID {
			return ErrUnauthorized
		}
		e, err := q.LockFactor(ctx, c.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if !e.ConfirmedAt.Valid {
			return insert(ctx, q, c.ID, s)
		}
		now := clock.Now()
		expiry := s.CreatedAt.Add(5 * time.Minute)
		if h == nil || !now.Before(expiry) {
			return ErrUnauthorized
		}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		pending = true
		digest := identityDigest(i, owner.CreatedAt)
		return q.StartChallenge(ctx, db.StartChallengeParams{ID: id, EnrollmentID: e.ID, ChallengeHash: h[:], PasswordDigest: digest[:], CreatedAt: now, ExpiresAt: expiry})
	})
	return pending, err
}

func (p postgresStore) UnlinkIdentity(ctx context.Context, c Credential, h [32]byte, clock Clock, i Identity, issuers func(time.Time) []string, passkeysEnabled bool, a Authorization) error {
	return p.change(ctx, c, h, clock, UnlinkOIDC, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		created, err := q.UnlinkIdentity(ctx, db.UnlinkIdentityParams{AccountID: c.ID, Issuer: i.Issuer, Subject: i.Subject})
		if err != nil {
			return lookupError(err)
		}
		return remaining(ctx, q, c, r.CreatedAt, issuers, passkeysEnabled, identityDigest(i, created))
	})
}
