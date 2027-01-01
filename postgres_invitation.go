// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/subtle"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Nested store operations use savepoints. Only the outer commit publishes
// the account, authentication result and application writes.
type invitationTx struct {
	pgx.Tx
	replacedEmailProof []byte
}

func (t invitationTx) BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error) {
	if opts.IsoLevel != pgx.ReadCommitted || opts.AccessMode != "" {
		return nil, ErrInvalid
	}
	return t.Begin(ctx)
}

func (p postgresStore) InvitationTransaction(ctx context.Context, run func(pgx.Tx, Store, string) error) error {
	return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		bound := &invitationTx{Tx: tx}
		if err := run(tx, postgresStore{bound, p.schema}, string(p.schema)); err != nil {
			return err
		}
		// Take the old flow lock only after locking the invitation, as deletion does.
		if bound.replacedEmailProof != nil {
			return p.schema.Queries(tx).ForgetBinding(ctx, bound.replacedEmailProof)
		}
		return nil
	})
}

type invitationWork struct {
	*db.Queries
	tx    pgx.Tx
	store Store
	actor db.LockAuthorizerRow
}

func (s *Service) invitationWork(ctx context.Context, run func(invitationWork) error) error {
	if s.invitations == nil {
		return ErrForbidden
	}
	return s.invitations.InvitationTransaction(ctx, func(tx pgx.Tx, store Store, name string) error {
		schema, err := db.Resolve(name)
		if err != nil {
			return err
		}
		return run(invitationWork{Queries: schema.Queries(tx), tx: tx, store: store})
	})
}

func (s *Service) withActor(ctx context.Context, c Credential, h [32]byte, run func(invitationWork) error) error {
	return s.invitationWork(ctx, func(w invitationWork) error {
		if _, err := w.LockAccount(ctx, db.LockAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, PasswordHash: c.PasswordHash}); err != nil {
			return lookupError(err)
		}
		auth, err := w.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
		if err != nil {
			return lookupError(err)
		}
		if !s.cfg.Clock.Now().Before(auth.ExpiresAt) {
			return ErrUnauthorized
		}
		w.actor = auth
		if err = run(w); err != nil {
			return err
		}
		if !s.cfg.Clock.Now().Before(auth.ExpiresAt) {
			return ErrUnauthorized
		}
		return nil
	})
}

func metadata(r db.Invitation) InvitationMetadata {
	return InvitationMetadata{Id: r.ID, Delivery: r.Delivery, Inviter: r.Inviter, Purpose: r.Purpose, Scope: r.Scope, CreatedAt: r.CreatedAt.UTC(), ExpiresAt: r.ExpiresAt.UTC(), RevokedAt: optionalTime(r.RevokedAt), Uses: r.Uses, MaxUses: r.MaxUses}
}

// detailed adds what only scoped and trusted server lists show.
func detailed(r db.Invitation) InvitationMetadata {
	m := metadata(r)
	m.Email, m.Payload = r.EmailKey, r.Payload
	return m
}

func proposal(r db.Invitation) *ManagedInvitation {
	return &ManagedInvitation{metadata(r), r.EmailKey, r.Payload}
}

func (w invitationWork) add(ctx context.Context, issuer pgtype.UUID, m InvitationMetadata, v InvitationInput, d [32]byte) error {
	return w.AddInvitation(ctx, db.AddInvitationParams{ID: m.Id, IssuerID: issuer, TokenHash: d[:], Delivery: m.Delivery, EmailKey: v.Email, Inviter: m.Inviter, Purpose: m.Purpose, Payload: v.Payload, CreatedAt: m.CreatedAt, ExpiresAt: m.ExpiresAt, MaxUses: m.MaxUses, Scope: m.Scope})
}

func (s *Service) saveInvitation(ctx context.Context, c Credential, h [32]byte, m InvitationMetadata, v InvitationInput, d [32]byte) error {
	if !s.invitations.Authorize(ctx, c.Account, "create", &ManagedInvitation{m, v.Email, v.Payload}) {
		return ErrForbidden
	}
	return s.withActor(ctx, c, h, func(w invitationWork) error {
		if !s.cfg.Clock.Now().Before(m.ExpiresAt) {
			return ErrInvalid
		}
		return w.add(ctx, pgtype.UUID{Bytes: c.ID, Valid: true}, m, v, d)
	})
}

func (s *Service) saveServerInvitation(ctx context.Context, m InvitationMetadata, v InvitationInput, d [32]byte) error {
	return s.invitationWork(ctx, func(w invitationWork) error { return w.add(ctx, pgtype.UUID{}, m, v, d) })
}

func (s *Service) importInvitation(ctx context.Context, v ImportedInvitation) error {
	return s.invitationWork(ctx, func(w invitationWork) error {
		p := db.ImportInvitationParams{ID: v.ID, Scope: v.Scope, TokenHash: v.TokenHash[:], Delivery: string(v.Delivery), EmailKey: v.Email, Inviter: v.Inviter, Purpose: v.Purpose, Payload: v.Payload, CreatedAt: v.CreatedAt, UpdatedAt: v.UpdatedAt, ExpiresAt: v.ExpiresAt, MaxUses: v.MaxUses, Uses: v.Uses}
		if v.IssuerID != nil {
			// The lock keeps a concurrent deletion from missing this invitation.
			if _, err := w.LockActiveAccount(ctx, *v.IssuerID); err != nil {
				return lookupError(err)
			}
			p.IssuerID = pgtype.UUID{Bytes: *v.IssuerID, Valid: true}
		}
		if v.RevokedAt != nil {
			p.RevokedAt = pgtype.Timestamptz{Time: *v.RevokedAt, Valid: true}
		}
		n, err := w.ImportInvitation(ctx, p)
		if err == nil && n == 0 {
			return ErrConflict
		}
		return err
	})
}

// collectPage expects one row more than the limit when another page follows.
// A nil visible keeps every row. The cursor also passes hidden rows.
func collectPage(rows []db.Invitation, limit int32, visible func(db.Invitation) bool, show func(db.Invitation) InvitationMetadata) InvitationPage {
	page := InvitationPage{Items: []InvitationMetadata{}}
	if len(rows) > int(limit) {
		rows = rows[:limit]
		page.NextCursor = rows[limit-1].ID.String()
	}
	for _, r := range rows {
		if visible == nil || visible(r) {
			page.Items = append(page.Items, show(r))
		}
	}
	return page
}

func (s *Service) listable(ctx context.Context, a Account) func(db.Invitation) bool {
	return func(r db.Invitation) bool { return s.invitations.Authorize(ctx, a, "list", proposal(r)) }
}

func (s *Service) invitationPage(ctx context.Context, c Credential, h [32]byte, q invitationQuery) (InvitationPage, error) {
	if !s.invitations.Authorize(ctx, c.Account, "list", nil) {
		return InvitationPage{}, ErrForbidden
	}
	var rows []db.Invitation
	err := s.withActor(ctx, c, h, func(w invitationWork) error {
		var err error
		rows, err = w.InvitationPage(ctx, db.InvitationPageParams{IssuerID: pgtype.UUID{Bytes: c.ID, Valid: true}, ID: q.after, Used: q.used, AtTime: s.cfg.Clock.Now(), PageSize: q.limit + 1})
		return err
	})
	if err != nil {
		return InvitationPage{}, err
	}
	return collectPage(rows, q.limit, s.listable(ctx, c.Account), metadata), nil
}

func (s *Service) scopeRows(ctx context.Context, w invitationWork, scope string, q invitationQuery) ([]db.Invitation, error) {
	return w.ScopedInvitationPage(ctx, db.ScopedInvitationPageParams{Scope: scope, ID: q.after, Used: q.used, AtTime: s.cfg.Clock.Now(), PageSize: q.limit + 1})
}

func (s *Service) scopedInvitationPage(ctx context.Context, c Credential, h [32]byte, scope string, q invitationQuery) (InvitationPage, error) {
	var rows []db.Invitation
	err := s.withActor(ctx, c, h, func(w invitationWork) error {
		var err error
		rows, err = s.scopeRows(ctx, w, scope, q)
		return err
	})
	if err != nil {
		return InvitationPage{}, err
	}
	return collectPage(rows, q.limit, s.listable(ctx, c.Account), detailed), nil
}

func (s *Service) serverInvitationPage(ctx context.Context, scope *string, q invitationQuery) (InvitationPage, error) {
	var rows []db.Invitation
	err := s.invitationWork(ctx, func(w invitationWork) error {
		var err error
		if scope != nil {
			rows, err = s.scopeRows(ctx, w, *scope, q)
			return err
		}
		rows, err = w.UnscopedServerInvitationPage(ctx, db.UnscopedServerInvitationPageParams{ID: q.after, Used: q.used, AtTime: s.cfg.Clock.Now(), PageSize: q.limit + 1})
		return err
	})
	if err != nil {
		return InvitationPage{}, err
	}
	return collectPage(rows, q.limit, nil, detailed), nil
}

// manages reports whether the row is within reach of the request: the named
// scope, or without one the account's own unscoped invitations.
func manages(r db.Invitation, id uuid.UUID, scope *string) bool {
	if scope != nil {
		return r.Scope != nil && *r.Scope == *scope
	}
	return r.Scope == nil && r.IssuerID.Valid && r.IssuerID.Bytes == id
}

func (s *Service) withdrawInvitation(ctx context.Context, c Credential, h [32]byte, id uuid.UUID, scope *string) error {
	return s.withActor(ctx, c, h, func(w invitationWork) error {
		r, err := w.LockInvitation(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !manages(r, c.ID, scope) {
			return nil
		}
		if err != nil {
			return err
		}
		if !s.invitations.Authorize(ctx, c.Account, "revoke", proposal(r)) {
			return ErrForbidden
		}
		return w.WithdrawInvitation(ctx, db.WithdrawInvitationParams{ID: id, AtTime: s.cfg.Clock.Now()})
	})
}

func (s *Service) cancelDelivery(ctx context.Context, id uuid.UUID, proof []byte) error {
	return s.invitationWork(ctx, func(w invitationWork) error {
		if proof != nil {
			return w.ForgetInvitationConfirmation(ctx, db.ForgetInvitationConfirmationParams{ConfirmationHash: proof, UpdatedAt: s.cfg.Clock.Now()})
		}
		return w.WithdrawInvitation(ctx, db.WithdrawInvitationParams{ID: id, AtTime: s.cfg.Clock.Now()})
	})
}

func availability(r db.Invitation, now time.Time) error {
	switch {
	case r.RevokedAt.Valid:
		return ErrInvitationRevoked
	case !now.Before(r.ExpiresAt):
		return ErrInvitationExpired
	case r.Uses >= r.MaxUses:
		return ErrInvitationExhausted
	}
	return nil
}

func addressProof(r db.Invitation, key string, verified bool, proof []byte, now time.Time) error {
	if r.EmailKey == nil {
		return nil
	}
	if key != "" && key != *r.EmailKey {
		return ErrInvitationMismatch
	}
	if verified || r.Delivery == "mail" {
		return nil
	}
	if !now.Before(r.ConfirmationExpiresAt.Time) || subtle.ConstantTimeCompare(proof, r.ConfirmationHash) != 1 {
		return ErrInvitationConfirmation
	}
	return nil
}

type invitationState struct {
	db.Invitation
	proof    []byte
	deadline time.Time
}

func (w invitationWork) resolve(ctx context.Context, ref invitationRef, lock bool) (invitationState, error) {
	var r invitationState
	var err error
	if ref.kind == "" {
		r.Invitation, err = w.ReadInvitation(ctx, ref.digest[:])
		r.proof = ref.proof
		r.deadline = r.ExpiresAt
	} else {
		var f db.InvitationFlow
		f, err = w.InvitationBinding(ctx, db.InvitationBindingParams{Kind: ref.kind, BindingHash: ref.digest[:]})
		if err == nil {
			r.ID = f.InvitationID
			r.deadline = f.ExpiresAt
			r.proof = f.ProofHash
			if !lock {
				r.Invitation, err = w.InvitationByID(ctx, r.ID)
			}
		}
	}
	if err == nil && lock {
		r.Invitation, err = w.LockInvitation(ctx, r.ID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return r, ErrInvitationInvalid
	}
	return r, err
}

func (r invitationState) check(now time.Time) error {
	if err := availability(r.Invitation, now); err != nil {
		return err
	}
	if !now.Before(r.deadline) {
		return ErrInvitationExpired
	}
	return nil
}

func (s *Service) preview(ctx context.Context, c Credential, ref invitationRef) (InvitationPreview, error) {
	out := InvitationPreview{Status: "open"}
	err := s.invitationWork(ctx, func(w invitationWork) error {
		r, err := w.resolve(ctx, ref, false)
		if err != nil {
			return err
		}
		out.Inviter, out.Purpose = &r.Inviter, &r.Purpose
		verified := false
		if c.ID != uuid.Nil {
			prior, err := w.InvitationAccepted(ctx, db.InvitationAcceptedParams{InvitationID: r.ID, Owner: c.ID})
			if err != nil {
				return err
			}
			if prior {
				out.Status = "accepted"
				return nil
			}
			a, err := w.MailAddress(ctx, c.ID)
			if err != nil {
				return lookupError(err)
			}
			verified = a.Verified
		}
		now := s.cfg.Clock.Now()
		if err = r.check(now); err != nil {
			return err
		}
		return addressProof(r.Invitation, c.EmailKey, verified, r.proof, now)
	})
	return out, err
}

func (s *Service) prepareConfirmation(ctx context.Context, h, d [32]byte, locale InvitationLocale, secret string) (Message, error) {
	var msg Message
	err := s.invitationWork(ctx, func(w invitationWork) error {
		r, err := w.resolve(ctx, invitationRef{digest: h}, true)
		if err != nil {
			return err
		}
		now := s.cfg.Clock.Now().UTC()
		if r.check(now) != nil || r.EmailKey == nil || r.Delivery != "link" || !s.cfg.Allow(ctx, *r.EmailKey) {
			return ErrForbidden
		}
		expiry := now.Add(15 * time.Minute)
		if r.ExpiresAt.Before(expiry) {
			expiry = r.ExpiresAt
		}
		msg = invitationMessage(InvitationConfirmation, *r.EmailKey, secret, s.invitations.Destination+"#confirmation="+secret, locale, metadata(r.Invitation), now, expiry)
		return w.SaveInvitationConfirmation(ctx, db.SaveInvitationConfirmationParams{ID: r.ID, ConfirmationHash: d[:], ConfirmationExpiresAt: pgtype.Timestamptz{Time: expiry, Valid: true}, UpdatedAt: now})
	})
	return msg, err
}

func (s *Service) accept(ctx context.Context, c Credential, h [32]byte, ref invitationRef) error {
	return s.withActor(ctx, c, h, func(w invitationWork) error {
		if ref.kind == "session" {
			// Each full login carries at most one continuation. Its session UUID
			// identifies the acceptance after the transient binding is gone.
			prior, err := w.AcceptedContinuation(ctx, db.AcceptedContinuationParams{ID: w.actor.ID, Owner: c.ID})
			if err != nil || prior {
				return err
			}
		}
		r, err := w.resolve(ctx, ref, true)
		if err != nil {
			return err
		}
		prior, err := w.InvitationAccepted(ctx, db.InvitationAcceptedParams{InvitationID: r.ID, Owner: c.ID})
		if err != nil || prior {
			return err
		}
		return s.applyInvitation(ctx, w, c, r, ref, time.Time{})
	})
}

func (s *Service) applyInvitation(ctx context.Context, w invitationWork, c Credential, r invitationState, ref invitationRef, now time.Time) error {
	a, err := w.MailAddress(ctx, c.ID)
	if err != nil {
		return lookupError(err)
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return ErrForbidden
	}
	if now.IsZero() {
		now = s.cfg.Clock.Now().UTC()
	}
	if err = r.check(now); err != nil {
		return err
	}
	if w.actor.ID != uuid.Nil && !now.Before(w.actor.ExpiresAt) {
		return ErrUnauthorized
	}
	if err = addressProof(r.Invitation, c.EmailKey, a.Verified, r.proof, now); err != nil {
		if !ref.trusted || !errors.Is(err, ErrInvitationConfirmation) {
			return err
		}
	} else if !a.Verified && r.EmailKey != nil {
		// A link from an earlier verification must not outlive a changed address.
		if err = w.ForgetDeletion(ctx, c.ID); err != nil {
			return err
		}
		if err = w.VerifyAddress(ctx, db.VerifyAddressParams{ID: c.ID, UpdatedAt: now}); err != nil {
			return err
		}
	}
	id := w.actor.ID
	if ref.kind != "session" {
		id, err = uuid.NewV7()
		if err != nil {
			return err
		}
	}
	if err = w.SaveAcceptance(ctx, db.SaveAcceptanceParams{ID: id, InvitationID: r.ID, Owner: c.ID, CreatedAt: now}); err != nil {
		return err
	}
	if err = w.SpendInvitation(ctx, db.SpendInvitationParams{ID: r.ID, UpdatedAt: now}); err != nil {
		return err
	}
	if ref.kind != "" {
		if err = w.ForgetBinding(ctx, ref.digest[:]); err != nil {
			return err
		}
	}
	if err = s.invitations.Apply(ctx, w.tx, Acceptance{id, r.ID, c.ID, r.Payload}); err != nil {
		return errors.New("invitation application failed")
	}
	return nil
}

func (w invitationWork) bind(ctx context.Context, r invitationState, kind string, d [32]byte, now, expiry time.Time) error {
	if r.deadline.Before(expiry) {
		expiry = r.deadline
	}
	if !now.Before(expiry) {
		return ErrInvitationExpired
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return w.BindInvitation(ctx, db.BindInvitationParams{ID: id, InvitationID: r.ID, Kind: kind, BindingHash: d[:], ProofHash: r.proof, CreatedAt: now, ExpiresAt: expiry})
}

// Commit global cleanup before waiting for an account or invitation lock.
func (p postgresStore) pruneLogin(ctx context.Context, kind string, now time.Time) error {
	q := p.schema.Queries(p.pool)
	if kind == "oidc" {
		if err := pruneProvider(ctx, q, now); err != nil {
			return err
		}
	} else if err := q.PruneEmailChallenges(ctx, now); err != nil {
		return err
	} else if err := q.PruneEmailSignIns(ctx, now); err != nil {
		return err
	}
	return q.PruneBindings(ctx, now)
}

func (s *Service) bindLogin(ctx context.Context, ref invitationRef, kind, key string, d [32]byte, expiry time.Time, save func(Store) error) error {
	if cleaner, ok := s.cfg.Store.(interface {
		pruneLogin(context.Context, string, time.Time) error
	}); ok {
		if err := cleaner.pruneLogin(ctx, kind, s.cfg.Clock.Now()); err != nil {
			return err
		}
	}
	return s.invitationWork(ctx, func(w invitationWork) error {
		if err := save(w.store); err != nil {
			return err
		}
		r, err := w.resolve(ctx, ref, true)
		if err != nil {
			return err
		}
		now := s.cfg.Clock.Now().UTC()
		if err = r.check(now); err != nil {
			return err
		}
		if key != "" && r.EmailKey != nil && *r.EmailKey != key {
			return ErrInvitationMismatch
		}
		return w.bind(ctx, r, kind, d, now, expiry)
	})
}

func (s *Service) invitedLogin(ctx context.Context, ref invitationRef, c Credential, g Session, create bool, save func(Store) error) error {
	var challenge *ChallengeRequired
	var key *EmailPasskeyRequired
	err := s.invitationWork(ctx, func(w invitationWork) error {
		if create {
			// Reject unusable links before probing address uniqueness. Lock and
			// check again after the account and credentials have been inserted.
			initial, err := w.resolve(ctx, ref, false)
			if err != nil {
				return err
			}
			now := s.cfg.Clock.Now()
			if err = initial.check(now); err != nil {
				return err
			}
			if err = addressProof(initial.Invitation, c.EmailKey, ref.kind == "email" || ref.trusted, initial.proof, now); err != nil {
				return err
			}
		}
		if err := save(w.store); err != nil && !errors.As(err, &challenge) && !errors.As(err, &key) {
			return err
		}
		r, err := w.resolve(ctx, ref, true)
		if err != nil {
			return err
		}
		now := s.cfg.Clock.Now().UTC()
		if !now.Before(g.ExpiresAt) {
			return ErrUnauthorized
		}
		if create {
			return s.applyInvitation(ctx, w, c, r, ref, time.Time{})
		}
		if err = r.check(now); err != nil {
			return err
		}
		if err = w.ForgetBinding(ctx, ref.digest[:]); err != nil {
			return err
		}
		d, expiry := g.TokenHash, g.ExpiresAt
		if challenge != nil {
			d, _ = session.Digest(challenge.Challenge)
			expiry = challenge.ExpiresAt
		}
		if key != nil {
			d, _ = session.Digest(key.Challenge)
			expiry = key.ExpiresAt
		}
		return w.bind(ctx, r, "session", d, now, expiry)
	})
	if err == nil && key != nil {
		return key
	}
	if err == nil && challenge != nil {
		return challenge
	}
	return err
}

// Lock the whole batch in UUID order, even when the supplied invitation
// must be applied first. A failed membership also rolls back the email link.
func (s *Service) addressedSignup(ctx context.Context, ref *invitationRef, c Credential, g Session, save func(Store) error) error {
	return s.invitationWork(ctx, func(w invitationWork) error {
		if err := save(w.store); err != nil {
			return err
		}
		var first invitationState
		params := db.LockAddressedInvitationsParams{Address: c.EmailKey, AtTime: s.cfg.Clock.Now(), Remaining: 100}
		if ref != nil {
			var err error
			first, err = w.resolve(ctx, *ref, false)
			if err != nil {
				return err
			}
			params.FirstID = first.ID
			params.Remaining--
		}
		rows, err := w.LockAddressedInvitations(ctx, params)
		if err != nil {
			return err
		}
		now := s.cfg.Clock.Now().UTC()
		if !now.Before(g.ExpiresAt) {
			return ErrUnauthorized
		}
		if ref != nil {
			found := false
			for _, row := range rows {
				if row.ID == first.ID {
					first.Invitation = row
					found = true
					break
				}
			}
			if !found {
				return ErrInvitationInvalid
			}
			if err = s.applyInvitation(ctx, w, c, first, *ref, now); err != nil {
				return err
			}
		}
		for _, row := range rows {
			if row.ID == first.ID || availability(row, now) != nil {
				continue
			}
			r := invitationState{Invitation: row, deadline: row.ExpiresAt}
			if err = s.applyInvitation(ctx, w, c, r, invitationRef{}, now); err != nil {
				return err
			}
		}
		return nil
	})
}
