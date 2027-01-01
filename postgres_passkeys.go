// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

var _ PasskeyStore = postgresStore{}

func (p postgresStore) SaveCeremony(ctx context.Context, h [32]byte, c Ceremony, clock Clock, access CeremonyAccess) error {
	now := clock.Now().UTC()
	q := p.schema.Queries(p.pool)
	if err := q.PruneCeremonies(ctx, now); err != nil {
		return err
	}
	bound := c.Kind != "login"
	params := db.SaveCeremonyParams{BrowserHash: h[:], Kind: c.Kind, RpID: c.RPID, Origin: c.Origin, AccountID: pgtype.UUID{Bytes: c.AccountID, Valid: bound}, SessionID: pgtype.UUID{Bytes: c.SessionID, Valid: bound}, SessionData: c.Data, CreatedAt: now, ExpiresAt: c.ExpiresAt}
	if !bound {
		return q.SaveCeremony(ctx, params)
	}
	if c.AccountID != access.Credential.ID {
		return ErrUnauthorized
	}
	return p.start(ctx, access.Credential, access.SessionHash, clock, c.Kind, access.Operation, access.Authorization, h, c.ExpiresAt, func(q *db.Queries, sid uuid.UUID) error {
		if sid != c.SessionID {
			return ErrUnauthorized
		}
		return q.SaveCeremony(ctx, params)
	})
}

func (p postgresStore) ConsumeCeremony(ctx context.Context, h [32]byte) (Ceremony, error) {
	c, err := p.schema.Queries(p.pool).TakeCeremony(ctx, h[:])
	return Ceremony{h, c.Kind, c.RpID, c.Origin, c.AccountID.Bytes, c.SessionID.Bytes, c.SessionData, c.ExpiresAt}, lookupError(err)
}

func (p postgresStore) PasskeyOwner(ctx context.Context, id []byte) (Credential, error) {
	a, err := p.schema.Queries(p.pool).PasskeyOwner(ctx, id)
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) manage(ctx context.Context, c Credential, h [32]byte, clock Clock, fn func(*db.Queries, uuid.UUID, time.Time) error) error {
	return p.locked(ctx, c, func(q *db.Queries) error {
		s, err := q.LockAuthorizer(ctx, db.LockAuthorizerParams{AccountID: c.ID, TokenHash: h[:]})
		if err != nil {
			return lookupError(err)
		}
		now := clock.Now().UTC()
		if !now.Before(s.ExpiresAt) {
			return ErrUnauthorized
		}
		return fn(q, s.ID, now)
	})
}

const keyBatchSize = 64

func (p postgresStore) Passkeys(ctx context.Context, c Credential, h [32]byte, clock Clock, after []byte, limit int32) (uuid.UUID, []Passkey, error) {
	var id uuid.UUID
	list := []Passkey{}
	err := p.manage(ctx, c, h, clock, func(q *db.Queries, s uuid.UUID, _ time.Time) error {
		id = s
		page := db.KeyMetadataParams{AccountID: c.ID, CredentialID: after, Limit: keyBatchSize}
		if limit > 0 {
			page.Limit = limit
		}
		for {
			keys, err := q.KeyMetadata(ctx, page)
			if err != nil {
				return err
			}
			for _, k := range keys {
				list = append(list, Passkey{base64.RawURLEncoding.EncodeToString(k.CredentialID), k.CreatedAt.UTC()})
			}
			if limit > 0 || len(keys) < keyBatchSize {
				return nil
			}
			page.CredentialID = keys[len(keys)-1].CredentialID
		}
	})
	return id, list, err
}

func (p postgresStore) RegisterPasskey(ctx context.Context, c Credential, h [32]byte, clock Clock, state Ceremony, k webauthn.Credential) (Passkey, error) {
	var result Passkey
	err := p.manage(ctx, c, h, clock, func(q *db.Queries, s uuid.UUID, now time.Time) error {
		if s != state.SessionID || state.AccountID != c.ID || !now.Before(state.ExpiresAt) {
			return ErrUnauthorized
		}
		if err := complete(ctx, q, c, s, RegisterPasskey, state.Binding, now); err != nil {
			return err
		}
		now = now.Truncate(time.Microsecond)
		if err := savePasskey(ctx, q, c, k, now); err != nil {
			return err
		}
		result = Passkey{base64.RawURLEncoding.EncodeToString(k.ID), now}
		return nil
	})
	return result, err
}

func (p postgresStore) RemovePasskey(ctx context.Context, c Credential, h [32]byte, clock Clock, id []byte, f FirstFactors, a Authorization) error {
	return p.change(ctx, c, h, clock, RemovePasskey, a, func(q *db.Queries, r db.SaveAuthorizationParams) error {
		if err := deselectEmail(ctx, q, c, id, r.CreatedAt, false); err != nil {
			return err
		}
		key, err := q.DeleteKey(ctx, db.DeleteKeyParams{AccountID: c.ID, CredentialID: id})
		if err != nil {
			return lookupError(err)
		}
		return remaining(ctx, q, c, r.CreatedAt, f, keyDigest(id, key.PublicKey, key.CreatedAt))
	})
}

func remaining(ctx context.Context, q *db.Queries, c Credential, now time.Time, f FirstFactors, digest [32]byte) error {
	if err := q.ForgetCredentialLogin(ctx, db.ForgetCredentialLoginParams{AccountID: c.ID, PasswordDigest: digest[:]}); err != nil {
		return err
	}
	if err := q.ForgetCredentialDeletion(ctx, db.ForgetCredentialDeletionParams{AccountID: c.ID, CredentialDigest: digest[:]}); err != nil {
		return err
	}
	if err := q.InvalidatePending(ctx, db.InvalidatePendingParams{AccountID: c.ID, UpdatedAt: now}); err != nil {
		return err
	}
	state, err := available(ctx, q, c.ID, c.PasswordHash, f, now)
	if err != nil {
		return err
	}
	if !state.Remains(false) {
		return ErrConflict
	}
	return nil
}

func (postgresStore) SupportsTenantIssuers() {}

func available(ctx context.Context, q *db.Queries, id uuid.UUID, hash *string, f FirstFactors, now time.Time) (MethodSnapshot, error) {
	state := MethodSnapshot{PasswordSet: hash != nil, OtherMethod: f.Password && password.Usable(hash)}
	if f.UsableIssuer != nil || f.Issuers != nil {
		var fixed []string
		if f.Issuers != nil {
			fixed = f.Issuers(now)
		}
		rows, err := q.IdentityCounts(ctx, id)
		if err != nil {
			return state, err
		}
		for _, r := range rows {
			if f.UsableIssuer != nil && f.UsableIssuer(r.Issuer, now) || f.UsableIssuer == nil && slices.Contains(fixed, r.Issuer) {
				state.Issuers = append(state.Issuers, r.Issuer)
				state.UsableLinks += r.Total
			}
		}
	}
	if f.EmailSignIn && !state.OtherMethod {
		a, err := q.MailAddress(ctx, id)
		if err != nil {
			return state, lookupError(err)
		}
		state.OtherMethod = a.Verified
	}
	if state.OtherMethod || !f.Passkey {
		return state, nil
	}
	page := db.KeyMaterialParams{AccountID: id, CredentialID: []byte{}, Limit: keyBatchSize}
	for {
		keys, err := q.KeyMaterial(ctx, page)
		if err != nil {
			return state, err
		}
		for _, k := range keys {
			if _, err := webauthncose.ParsePublicKey(k.PublicKey); err == nil {
				state.OtherMethod = true
				return state, nil
			}
		}
		if len(keys) < keyBatchSize {
			return state, nil
		}
		page.CredentialID = keys[len(keys)-1].CredentialID
	}
}

// Use the existing first-factor digest slot. The domain prefix separates
// this binding from a PHC hash. Counts and backup flags may change meanwhile.
func keyDigest(credentialID, publicKey []byte, createdAt time.Time) [32]byte {
	id := sha256.Sum256(credentialID)
	key := sha256.Sum256(publicKey)
	b := append([]byte("passkey\x00"), id[:]...)
	b = append(b, key[:]...)
	return sha256.Sum256(createdAt.UTC().AppendFormat(b, time.RFC3339Nano))
}

func checkBinding(ctx context.Context, q *db.Queries, c Credential, digest []byte) error {
	return checkLoginBinding(ctx, q, c, digest, SignInPolicy{})
}

func checkLoginBinding(ctx context.Context, q *db.Queries, c Credential, digest []byte, policy SignInPolicy) error {
	if policy.EmailSignIn {
		owner, err := q.EmailOwner(ctx, c.EmailKey)
		if err != nil {
			return lookupError(err)
		}
		if owner.ID == c.ID && owner.Email == c.Email && !owner.DeletedAt.Valid && owner.EmailVerifiedAt.Valid {
			d := emailBinding(c.Account, owner.EmailVerifiedAt.Time)
			if bytes.Equal(d[:], digest) {
				enabled, err := q.EmailPolicy(ctx, c.ID)
				if err != nil {
					return err
				}
				if enabled {
					return ErrUnauthorized
				}
				return nil
			}
		}
	}
	if c.PasswordHash != nil {
		hash := sha256.Sum256([]byte(*c.PasswordHash))
		if bytes.Equal(hash[:], digest) {
			if policy.DisablePasswordLogin {
				return ErrForbidden
			}
			return nil
		}
	}
	for offset := int32(0); ; offset += keyBatchSize {
		rows, err := q.IdentityBindings(ctx, db.IdentityBindingsParams{AccountID: c.ID, Limit: keyBatchSize, Offset: offset})
		if err != nil {
			return err
		}
		for _, r := range rows {
			d := identityDigest(Identity{r.Issuer, r.Subject}, r.CreatedAt)
			if bytes.Equal(d[:], digest) {
				return nil
			}
		}
		if len(rows) < keyBatchSize {
			break
		}
	}
	page := db.KeyBindingsParams{AccountID: c.ID, CredentialID: []byte{}, Limit: keyBatchSize}
	for {
		keys, err := q.KeyBindings(ctx, page)
		if err != nil {
			return err
		}
		for _, k := range keys {
			hash := keyDigest(k.CredentialID, k.PublicKey, k.CreatedAt)
			if bytes.Equal(hash[:], digest) {
				return nil
			}
		}
		if len(keys) < keyBatchSize {
			return ErrUnauthorized
		}
		page.CredentialID = keys[len(keys)-1].CredentialID
	}
}

func storedKey(k db.PasskeyCredential) webauthn.Credential {
	key := webauthn.Credential{
		ID: k.CredentialID, PublicKey: k.PublicKey, AttestationType: k.AttestationType,
		Authenticator: webauthn.Authenticator{AAGUID: k.Aaguid, SignCount: uint32(k.SignCount)},
		Flags:         webauthn.CredentialFlags{BackupEligible: k.BackupEligible, BackupState: k.BackupState, UserVerified: k.UvInitialized},
	}
	for _, v := range k.Transports {
		key.Transport = append(key.Transport, protocol.AuthenticatorTransport(v))
	}
	return key
}

func (p postgresStore) AuthenticatePasskey(ctx context.Context, c Credential, clock Clock, a PasskeyAttempt, g Session) (bool, error) {
	pending := false
	err := p.locked(ctx, c, func(q *db.Queries) error {
		k, err := verifyPasskey(ctx, q, c, clock, a, g.ExpiresAt)
		if err != nil {
			return err
		}
		now := clock.Now().UTC()
		if !a.Verified || !k.UvInitialized {
			e, err := q.LockFactor(ctx, c.ID)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
			if e.ConfirmedAt.Valid {
				expiry := g.CreatedAt.Add(5 * time.Minute)
				if a.ChallengeHash == nil || !now.Before(expiry) {
					return ErrUnauthorized
				}
				id, err := uuid.NewV7()
				if err != nil {
					return err
				}
				pending = true
				digest := keyDigest(k.CredentialID, k.PublicKey, k.CreatedAt)
				return q.StartChallenge(ctx, db.StartChallengeParams{ID: id, EnrollmentID: e.ID, ChallengeHash: a.ChallengeHash[:], PasswordDigest: digest[:], CreatedAt: now, ExpiresAt: expiry})
			}
		}
		return insert(ctx, q, c.ID, g)
	})
	return pending, err
}

func verifyPasskey(ctx context.Context, q *db.Queries, c Credential, clock Clock, a PasskeyAttempt, expiry time.Time) (db.PasskeyCredential, error) {
	k, err := q.LockKey(ctx, db.LockKeyParams{AccountID: c.ID, CredentialID: a.ID})
	if err != nil {
		return k, lookupError(err)
	}
	err = a.Verify(storedKey(k))
	now := clock.Now().UTC()
	if !now.Before(a.ExpiresAt) || !now.Before(expiry) {
		return k, ErrUnauthorized
	}
	if err != nil {
		return k, err
	}
	if k.SignCount != 0 && int64(a.Count) <= k.SignCount {
		return k, errPasskeyCounter
	}
	if err = q.UpdateKey(ctx, db.UpdateKeyParams{AccountID: c.ID, CredentialID: k.CredentialID, SignCount: int64(a.Count), BackupState: a.BackupState, UpdatedAt: now}); err != nil {
		return k, err
	}
	return k, nil
}

func savePasskey(ctx context.Context, q *db.Queries, c Credential, k webauthn.Credential, now time.Time) error {
	transports := make([]string, len(k.Transport))
	for i, v := range k.Transport {
		transports[i] = string(v)
	}
	now = now.Truncate(time.Microsecond)
	n, err := q.SaveKey(ctx, db.SaveKeyParams{AccountID: c.ID, CredentialID: k.ID, PublicKey: k.PublicKey, SignCount: int64(k.Authenticator.SignCount), Aaguid: k.Authenticator.AAGUID, Transports: transports, BackupEligible: k.Flags.BackupEligible, BackupState: k.Flags.BackupState, UvInitialized: k.Flags.UserVerified, AttestationType: k.AttestationType, CreatedAt: now})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrConflict
	}
	return nil
}
