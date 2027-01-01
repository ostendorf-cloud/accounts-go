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
	return p.saveAttempt(ctx, a, c, h, clock, op, auth, nil)
}

func (p postgresStore) SaveReturn(ctx context.Context, r OIDCReturn, c Credential, clock Clock, op CredentialOperation, auth Authorization) error {
	return p.saveAttempt(ctx, r.Attempt, c, r.SessionHash, clock, op, auth, &r)
}

func pruneProvider(ctx context.Context, q *db.Queries, now time.Time) error {
	if err := q.PruneOIDC(ctx, now); err != nil {
		return err
	}
	return q.PruneReturns(ctx, now)
}

func (p postgresStore) saveAttempt(ctx context.Context, a OIDCAttempt, c Credential, h [32]byte, clock Clock, op CredentialOperation, auth Authorization, r *OIDCReturn) error {
	q := p.schema.Queries(p.pool)
	if _, bound := p.pool.(*invitationTx); !bound {
		if err := pruneProvider(ctx, q, a.CreatedAt); err != nil {
			return err
		}
	}
	params := db.SaveOIDCParams{StateHash: a.State[:], BrowserHash: a.Browser[:], NonceHash: a.Nonce[:], ConfigHash: a.Config[:], ProviderID: a.Provider, Issuer: a.Issuer, ClientID: a.ClientID, RedirectUri: a.RedirectURI, Kind: a.Kind, Method: a.Method, Verifier: a.Verifier, CreatedAt: a.CreatedAt, ExpiresAt: a.ExpiresAt}
	save := func(q *db.Queries, id uuid.UUID) error {
		if a.Kind != "login" {
			params.AccountID = pgtype.UUID{Bytes: c.ID, Valid: true}
			params.SessionID = pgtype.UUID{Bytes: id, Valid: true}
		}
		if err := q.SaveOIDC(ctx, params); err != nil || r == nil {
			return err
		}
		v := db.SaveReturnParams{ID: r.ID, StateHash: a.State[:], BrowserHash: a.Browser[:], ConfigHash: a.Config[:], ProviderID: a.Provider, LandingPath: r.Path, Kind: a.Kind, AccountID: params.AccountID, SessionID: params.SessionID, CreatedAt: a.CreatedAt, Deadline: a.ExpiresAt}
		if h != ([32]byte{}) {
			v.SessionHash = h[:]
		}
		if a.Kind == "credential" {
			operation := string(op)
			v.Operation = &operation
		}
		return q.SaveReturn(ctx, v)
	}
	if a.Kind == "login" {
		if r == nil {
			return save(q, uuid.Nil)
		}
		return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error { return save(p.schema.Queries(tx), uuid.Nil) })
	}
	return p.start(ctx, c, h, clock, a.Kind, op, auth, a.State, a.ExpiresAt, save)
}

func (p postgresStore) TakeAttempt(ctx context.Context, id string, state, browser [32]byte, now time.Time) (OIDCAttempt, error) {
	return consumeAttempt(ctx, p.schema.Queries(p.pool), id, state, browser, now, false)
}

func consumeAttempt(ctx context.Context, q *db.Queries, id string, state, browser [32]byte, now time.Time, redirect bool) (OIDCAttempt, error) {
	r, err := q.ConsumeOIDC(ctx, db.ConsumeOIDCParams{StateHash: state[:], BrowserHash: browser[:], ProviderID: id, ExpiresAt: now, IsReturn: redirect})
	if err != nil {
		return OIDCAttempt{}, lookupError(err)
	}
	return OIDCAttempt{State: state, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt, Provider: id, Issuer: r.Issuer, ClientID: r.ClientID, RedirectURI: r.RedirectUri, Config: [32]byte(r.ConfigHash), Nonce: [32]byte(r.NonceHash), Kind: r.Kind, Method: r.Method, Verifier: r.Verifier, AccountID: r.AccountID.Bytes, SessionID: r.SessionID.Bytes}, nil
}

func (p postgresStore) Owner(ctx context.Context, i Identity) (Credential, error) {
	a, err := p.schema.Queries(p.pool).IdentityOwner(ctx, db.IdentityOwnerParams{Issuer: i.Issuer, Subject: i.Subject})
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) LinkTarget(ctx context.Context, id uuid.UUID) (Credential, error) {
	a, err := p.schema.Queries(p.pool).LinkTarget(ctx, id)
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func attach(ctx context.Context, q *db.Queries, id uuid.UUID, i Identity, email string, now time.Time) error {
	n, err := q.AttachIdentity(ctx, db.AttachIdentityParams{Issuer: i.Issuer, Subject: i.Subject, AccountID: id, CreatedAt: now})
	if err == nil && n == 0 {
		return ErrUnauthorized
	}
	if err != nil {
		return err
	}
	return saveIdentityEmail(ctx, q, i, email, now)
}

func saveIdentityEmail(ctx context.Context, q *db.Queries, i Identity, email string, now time.Time) error {
	if email == "" {
		return nil
	}
	key, err := uuid.NewV7()
	if err != nil {
		return err
	}
	return q.SaveIdentityEmail(ctx, db.SaveIdentityEmailParams{ID: key, Issuer: i.Issuer, Subject: i.Subject, Email: email, CreatedAt: now})
}

func (p postgresStore) AttachIdentity(ctx context.Context, id uuid.UUID, i Identity, email string, now time.Time) error {
	// A losing insert must see the winner's row in the next statement.
	return pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		if _, err := q.LockActiveAccount(ctx, id); err != nil {
			return lookupError(err)
		}
		n, err := q.AttachIdentity(ctx, db.AttachIdentityParams{Issuer: i.Issuer, Subject: i.Subject, AccountID: id, CreatedAt: now})
		if err != nil {
			return err
		}
		if n == 1 {
			return saveIdentityEmail(ctx, q, i, email, now)
		}
		owner, err := q.IdentityAccount(ctx, db.IdentityAccountParams{Issuer: i.Issuer, Subject: i.Subject})
		if errors.Is(err, pgx.ErrNoRows) || err == nil && owner != id {
			return ErrConflict
		}
		return err
	})
}

func (p postgresStore) LinkIdentity(ctx context.Context, c Credential, a OIDCAttempt, i Identity, email string, clock Clock) error {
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
		return attach(ctx, q, c.ID, i, email, now)
	})
}

func (p postgresStore) CreateIdentity(ctx context.Context, c Credential, i Identity, email string, s Session) error {
	return p.CreateIdentityWithProfile(ctx, c, i, email, s, nil)
}

func (p postgresStore) CreateIdentityWithProfile(ctx context.Context, c Credential, i Identity, email string, s Session, name *string) error {
	return p.CreateIdentityWithSeed(ctx, c, i, email, s, PreparedProfile{ProfileExport: ProfileExport{DisplayName: name}}, nil)
}

func (p postgresStore) CreateIdentityWithSeed(ctx context.Context, c Credential, i Identity, email string, s Session, profile PreparedProfile, created func(context.Context, pgx.Tx, Account) error) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		n, err := q.CreateAccount(ctx, db.CreateAccountParams{ID: c.ID, Email: c.Email, EmailKey: c.EmailKey, CreatedAt: s.CreatedAt})
		if err != nil {
			return err
		}
		if n == 0 {
			return ErrUnauthorized
		}
		if err = attach(ctx, q, c.ID, i, email, s.CreatedAt); err != nil {
			return err
		}
		if profile.FirstName != nil || profile.LastName != nil || profile.DisplayName != nil || profile.PictureVersion != nil {
			id, err := uuid.NewV7()
			if err != nil {
				return err
			}
			v := db.InsertProfileParams{ID: id, AccountID: c.ID, FirstName: profile.FirstName, LastName: profile.LastName, DisplayName: profile.DisplayName, Picture: profile.JPEG, CreatedAt: s.CreatedAt}
			if profile.PictureVersion != nil {
				v.PictureVersion = pgtype.UUID{Bytes: *profile.PictureVersion, Valid: true}
			}
			if err = q.InsertProfile(ctx, v); err != nil {
				return err
			}
		}
		if created != nil {
			if err = created(ctx, tx, c.Account); err != nil {
				return err
			}
		}
		return insert(ctx, q, c.ID, s)
	})
}

func identityDigest(i Identity, at time.Time) [32]byte {
	return sha256.Sum256([]byte("oidc\x00" + i.Issuer + "\x00" + i.Subject + "\x00" + at.UTC().Format(time.RFC3339Nano)))
}

func (p postgresStore) LoginIdentity(ctx context.Context, c Credential, i Identity, clock Clock, h *[32]byte, s Session) (bool, error) {
	return p.LoginReturnIdentity(ctx, c, i, clock, h, s, s.CreatedAt.Add(5*time.Minute))
}

func (p postgresStore) LoginReturnIdentity(ctx context.Context, c Credential, i Identity, clock Clock, h *[32]byte, s Session, expiry time.Time) (bool, error) {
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

func (p postgresStore) UnlinkIdentity(ctx context.Context, c Credential, h [32]byte, clock Clock, i Identity, f FirstFactors, a Authorization) error {
	return p.change(ctx, c, h, clock, UnlinkOIDC, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		created, err := q.UnlinkIdentity(ctx, db.UnlinkIdentityParams{AccountID: c.ID, Issuer: i.Issuer, Subject: i.Subject})
		if err != nil {
			return lookupError(err)
		}
		return remaining(ctx, q, c, r.CreatedAt, f, identityDigest(i, created))
	})
}

func (p postgresStore) SignInSnapshot(ctx context.Context, id uuid.UUID, h [32]byte, clock Clock, f FirstFactors, limit int32, after []byte) (MethodSnapshot, error) {
	m, _, _, err := p.snapshot(ctx, id, h, clock, f, limit, after, false)
	return m, err
}

func (p postgresStore) EmailPasskeySnapshot(ctx context.Context, id uuid.UUID, h [32]byte, clock Clock, f FirstFactors, limit int32, after []byte) (MethodSnapshot, bool, [][]byte, error) {
	return p.snapshot(ctx, id, h, clock, f, limit, after, true)
}

func (p postgresStore) snapshot(ctx context.Context, id uuid.UUID, h [32]byte, clock Clock, f FirstFactors, limit int32, after []byte, extended bool) (MethodSnapshot, bool, [][]byte, error) {
	var enabled bool
	var keys [][]byte
	var m MethodSnapshot
	err := pgx.BeginTxFunc(ctx, p.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		now := clock.Now()
		a, err := q.Active(ctx, db.ActiveParams{TokenHash: h[:], ExpiresAt: now})
		if err != nil {
			return lookupError(err)
		}
		if a.ID != id {
			return ErrUnauthorized
		}
		if extended {
			enabled, err = q.EmailPolicy(ctx, id)
			if err != nil {
				return err
			}
			keys, err = emailSelections(ctx, q, id)
			if err != nil {
				return err
			}
		}
		m, err = available(ctx, q, id, a.PasswordHash, f, now)
		if err != nil {
			return err
		}
		m.TOTPEnabled, err = q.HasFactor(ctx, id)
		if err != nil {
			return err
		}
		if m.TOTPEnabled {
			m.RecoveryCodesRemaining, err = q.RemainingCodes(ctx, id)
			if err != nil {
				return err
			}
		}
		page := db.IdentityPageParams{AccountID: id, FirstPage: len(after) == 0, PageSize: limit + 1}
		if len(after) > 0 {
			key, err := q.IdentityCursor(ctx, db.IdentityCursorParams{AccountID: id, CursorHash: after})
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrInvalid
			}
			if err != nil {
				return err
			}
			page.AfterTime, page.AfterIssuer, page.AfterSubject = key.CreatedAt, key.Issuer, key.Subject
		}
		rows, err := q.IdentityPage(ctx, page)
		if err != nil {
			return err
		}
		if len(rows) > int(limit) {
			rows = rows[:limit]
			m.Next = rows[limit-1].PositionHash
		}
		for _, r := range rows {
			m.Links = append(m.Links, IdentityLink{Identity: Identity{r.Issuer, r.Subject}, Email: r.Email, LinkedAt: r.CreatedAt})
		}
		return nil
	})
	return m, enabled, keys, err
}

func (p postgresStore) ClaimReturn(ctx context.Context, id string, state, browser [32]byte, now time.Time) (OIDCReturn, error) {
	var result OIDCReturn
	err := pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		q := p.schema.Queries(tx)
		a, err := consumeAttempt(ctx, q, id, state, browser, now, true)
		if err != nil {
			return err
		}
		r, err := q.ClaimReturn(ctx, db.ClaimReturnParams{StateHash: state[:], UpdatedAt: now})
		if err != nil {
			return lookupError(err)
		}
		result = OIDCReturn{Attempt: a, ID: r.ID, Path: r.LandingPath, Phase: "verifying"}
		return nil
	})
	return result, err
}

func (p postgresStore) FinishReturn(ctx context.Context, r OIDCReturn, now time.Time) error {
	v := db.FinishReturnParams{ID: r.ID, Phase: r.Phase, UpdatedAt: now, RetrieveUntil: now.Add(time.Minute)}
	if r.Phase == "ready" {
		if r.AppleToken != nil {
			v.RefreshKeyVersion = &r.AppleToken.KeyVersion
			v.RefreshCiphertext = r.AppleToken.Ciphertext
		}
		v.Issuer, v.Subject = &r.Identity.Issuer, &r.Identity.Subject
		if r.Email != "" {
			v.Email = &r.Email
			v.EmailVerified = r.EmailVerified
			if r.Attempt.Kind == "login" && r.EmailVerified && r.ProfileSeed != nil {
				seed := cleanSeed(*r.ProfileSeed)
				v.SeedGivenName, v.SeedFamilyName, v.SeedName, v.SeedPictureUrl = seed.GivenName, seed.FamilyName, seed.Name, seed.PictureURL
			}
		}
	}
	n, err := p.schema.Queries(p.pool).FinishReturn(ctx, v)
	if err == nil && n != 1 {
		return ErrUnauthorized
	}
	return err
}

func (p postgresStore) FindReturn(ctx context.Context, id uuid.UUID, browser [32]byte, now time.Time) (OIDCReturn, error) {
	v, err := p.schema.Queries(p.pool).FindReturn(ctx, db.FindReturnParams{ID: id, BrowserHash: browser[:], ExpiresAt: now})
	if err != nil {
		return OIDCReturn{}, lookupError(err)
	}
	a := OIDCAttempt{State: [32]byte(v.StateHash), Browser: browser, Config: [32]byte(v.ConfigHash), Provider: v.ProviderID, Kind: v.Kind, AccountID: v.AccountID.Bytes, SessionID: v.SessionID.Bytes, CreatedAt: v.CreatedAt, ExpiresAt: v.Deadline}
	r := OIDCReturn{ID: id, Attempt: a, Path: v.LandingPath, Phase: v.Phase}
	if v.SeedGivenName != nil || v.SeedFamilyName != nil || v.SeedName != nil || v.SeedPictureUrl != nil {
		seed := cleanSeed(ProfileSeed{GivenName: v.SeedGivenName, FamilyName: v.SeedFamilyName, Name: v.SeedName, PictureURL: v.SeedPictureUrl})
		r.ProfileSeed = &seed
	}
	if v.RefreshKeyVersion != nil {
		r.AppleToken = &AppleToken{KeyVersion: *v.RefreshKeyVersion, Ciphertext: v.RefreshCiphertext}
	}
	copy(r.SessionHash[:], v.SessionHash)
	if v.Operation != nil {
		r.Operation = CredentialOperation(*v.Operation)
	}
	if v.Issuer != nil {
		r.Identity = Identity{*v.Issuer, *v.Subject}
	}
	if v.Email != nil {
		r.Email = *v.Email
		r.EmailVerified = v.EmailVerified
	}
	return r, nil
}

func (p postgresStore) TakeReturn(ctx context.Context, r OIDCReturn, now time.Time) error {
	a := r.Attempt
	_, err := p.schema.Queries(p.pool).TakeReturn(ctx, db.TakeReturnParams{ID: r.ID, StateHash: a.State[:], BrowserHash: a.Browser[:], ConfigHash: a.Config[:], ExpiresAt: now})
	return lookupError(err)
}

func (p postgresStore) MicrosoftReservation(ctx context.Context, client, subject string) (uuid.UUID, uuid.UUID, error) {
	row, err := p.schema.Queries(p.pool).MicrosoftImport(ctx, db.MicrosoftImportParams{ClientID: client, Subject: subject})
	if errors.Is(err, pgx.ErrNoRows) {
		return uuid.Nil, uuid.Nil, nil
	}
	return row.ID, row.AccountID, err
}

func importDigest(r db.MicrosoftIdentityImport, issuer string) [32]byte {
	return sha256.Sum256([]byte("microsoft-import\x00" + r.ID.String() + "\x00" + r.ClientID + "\x00" + issuer + "\x00" + r.Subject))
}

func convertImport(ctx context.Context, q *db.Queries, r db.MicrosoftIdentityImport, issuer string) error {
	var email string
	if r.Email != nil {
		email = *r.Email
	}
	if err := attach(ctx, q, r.AccountID, Identity{issuer, r.Subject}, email, r.LinkedAt); err != nil {
		return err
	}
	return q.ConsumeMicrosoftImport(ctx, r.ID)
}

func (p postgresStore) LoginMicrosoftImport(ctx context.Context, c Credential, importID uuid.UUID, client string, i Identity, clock Clock, h *[32]byte, s Session, expiry time.Time) (bool, error) {
	pending := false
	err := p.locked(ctx, c, func(q *db.Queries) error {
		r, err := q.LockMicrosoftImport(ctx, db.LockMicrosoftImportParams{ID: importID, AccountID: c.ID})
		if err != nil {
			return lookupError(err)
		}
		if r.ClientID != client || r.Subject != i.Subject {
			return ErrUnauthorized
		}
		taken, err := q.IdentityExists(ctx, db.IdentityExistsParams{Issuer: i.Issuer, Subject: i.Subject})
		if err != nil {
			return err
		}
		if taken {
			return ErrUnauthorized
		}
		e, err := q.LockFactor(ctx, c.ID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		now := clock.Now().UTC()
		if !now.Before(expiry) || !now.Before(s.ExpiresAt) {
			return ErrUnauthorized
		}
		if !e.ConfirmedAt.Valid {
			if err := convertImport(ctx, q, r, i.Issuer); err != nil {
				return err
			}
			return insert(ctx, q, c.ID, s)
		}
		if h == nil {
			return ErrUnauthorized
		}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		digest := importDigest(r, i.Issuer)
		if err = q.StartChallenge(ctx, db.StartChallengeParams{ID: id, EnrollmentID: e.ID, ChallengeHash: h[:], PasswordDigest: digest[:], CreatedAt: now, ExpiresAt: expiry}); err != nil {
			return err
		}
		pending = true
		return q.ReserveMicrosoftImport(ctx, db.ReserveMicrosoftImportParams{ID: r.ID, Issuer: &i.Issuer, ChallengeID: pgtype.UUID{Bytes: id, Valid: true}, UpdatedAt: now})
	})
	return pending, err
}

func (p postgresStore) SaveAppleToken(ctx context.Context, id uuid.UUID, t AppleToken, now time.Time) error {
	n, err := p.schema.Queries(p.pool).SaveAppleToken(ctx, db.SaveAppleTokenParams{ID: t.ID, ID_2: id, ClientID: t.ClientID, Subject: t.Subject, KeyVersion: t.KeyVersion, SecretCiphertext: t.Ciphertext, CreatedAt: now})
	if err != nil {
		return errors.New("cannot save Apple token")
	}
	if n != 1 {
		return ErrUnauthorized
	}
	return nil
}

func (p postgresStore) DeletionAppleTokens(ctx context.Context, id uuid.UUID) ([]AppleToken, error) {
	rows, err := p.schema.Queries(p.pool).DeletionAppleTokens(ctx, id)
	if err != nil {
		return nil, err
	}
	tokens := make([]AppleToken, len(rows))
	for i, r := range rows {
		tokens[i] = AppleToken{ID: r.ID, ClientID: r.ClientID, Subject: r.Subject, KeyVersion: r.KeyVersion, Ciphertext: r.SecretCiphertext}
	}
	return tokens, nil
}

func (p postgresStore) EraseAppleToken(ctx context.Context, id uuid.UUID, t AppleToken) error {
	return p.schema.Queries(p.pool).EraseAppleToken(ctx, db.EraseAppleTokenParams{AccountID: id, ID: t.ID, SecretCiphertext: t.Ciphertext})
}
