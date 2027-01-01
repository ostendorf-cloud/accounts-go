// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
)

func startEmailLogin(ctx context.Context, q *db.Queries, r db.StartEmailChallengeParams, e db.LockFactorRow) error {
	if e.ConfirmedAt.Valid {
		r.EnrollmentID = pgtype.UUID{Bytes: e.ID, Valid: true}
	}
	return q.StartEmailChallenge(ctx, r)
}

func (p postgresStore) EmailPasskeyOwner(ctx context.Context, h [32]byte) (Credential, error) {
	a, err := p.schema.Queries(p.pool).EmailChallengeOwner(ctx, h[:])
	return Credential{Account{a.ID, a.Email}, a.EmailKey, a.PasswordHash}, lookupError(err)
}

func (p postgresStore) DiscardEmailCeremony(ctx context.Context, h [32]byte, clock Clock) error {
	return p.schema.Queries(p.pool).DiscardEmailCeremony(ctx, db.DiscardEmailCeremonyParams{BrowserHash: h[:], UpdatedAt: clock.Now().UTC()})
}

func emailSelections(ctx context.Context, q *db.Queries, id uuid.UUID) ([][]byte, error) {
	var keys [][]byte
	for offset := int32(0); ; offset += keyBatchSize {
		rows, err := q.EmailSelections(ctx, db.EmailSelectionsParams{AccountID: id, Limit: keyBatchSize, Offset: offset})
		if err != nil {
			return nil, err
		}
		keys = append(keys, rows...)
		if len(rows) < keyBatchSize {
			return keys, nil
		}
	}
}

func invalidateEmail(ctx context.Context, q *db.Queries, c Credential, now time.Time) error {
	if err := q.ClearEmailChallenges(ctx, c.ID); err != nil {
		return err
	}
	if err := q.InvalidateEmailProofs(ctx, db.InvalidateEmailProofsParams{AccountID: pgtype.UUID{Bytes: c.ID, Valid: true}, UpdatedAt: now}); err != nil {
		return err
	}
	a, err := q.EmailOwner(ctx, c.EmailKey)
	if err != nil {
		return err
	}
	if !a.EmailVerifiedAt.Valid {
		return nil
	}
	binding := emailBinding(c.Account, a.EmailVerifiedAt.Time)
	return q.InvalidateEmailTOTP(ctx, db.InvalidateEmailTOTPParams{AccountID: c.ID, PasswordDigest: binding[:], UpdatedAt: now})
}

func deselectEmail(ctx context.Context, q *db.Queries, c Credential, id []byte, now time.Time, required bool) error {
	n, err := q.DeselectEmailKey(ctx, db.DeselectEmailKeyParams{AccountID: c.ID, CredentialID: id})
	if err != nil {
		return err
	}
	if n == 0 {
		if required {
			return ErrConflict
		}
		return q.ClearEmailSelection(ctx, db.ClearEmailSelectionParams{AccountID: c.ID, Target: id})
	}
	keys, err := emailSelections(ctx, q, c.ID)
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return ErrConflict
	}
	return invalidateEmail(ctx, q, c, now)
}

func selectEmail(ctx context.Context, q *db.Queries, c Credential, target []byte, now time.Time, sid uuid.UUID, activate bool, step EmailPasskeyStep) error {
	if activate {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		if err = q.ActivateEmailPolicy(ctx, db.ActivateEmailPolicyParams{ID: id, AccountID: c.ID, CreatedAt: now}); err != nil {
			return err
		}
		codes := db.SaveEmailCodesParams{AccountID: c.ID, CreatedAt: now}
		for _, h := range step.Codes() {
			id, err = uuid.NewV7()
			if err != nil {
				return err
			}
			codes.Ids = append(codes.Ids, id)
			codes.Hashes = append(codes.Hashes, h[:])
		}
		if err = q.SaveEmailCodes(ctx, codes); err != nil {
			return err
		}
		if err = q.RevokeOthers(ctx, db.RevokeOthersParams{AccountID: c.ID, ID: sid, AtTime: now}); err != nil {
			return err
		}
	}
	id, err := uuid.NewV7()
	if err != nil {
		return err
	}
	n, err := q.SelectEmailKey(ctx, db.SelectEmailKeyParams{ID: id, AccountID: c.ID, CredentialID: target, AtTime: now})
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrConflict
	}
	return invalidateEmail(ctx, q, c, now)
}

func (p postgresStore) ApplyEmailPasskey(ctx context.Context, c Credential, clock Clock, step EmailPasskeyStep) error {
	var refusal error
	if step.Action == "select" {
		if err := p.schema.Queries(p.pool).PruneEmailChallenges(ctx, clock.Now()); err != nil {
			return err
		}
	}
	switch step.Action {
	case "select", "confirm", "disable", "deselect":
		err := p.manageLive(ctx, c, step.SessionHash, clock, step.IdleTimeout, func(q *db.Queries, sid uuid.UUID, now time.Time) error {
			if err := requireRecentSignIn(ctx, q, c.ID, sid, now, step.MaxAge); err != nil {
				return err
			}
			if _, err := lockEmailTarget(ctx, q, EmailSignInTarget{Account: c.Account, EmailKey: c.EmailKey}); err != nil {
				return err
			}
			switch step.Action {
			case "disable":
				if err := q.DisableEmailPolicy(ctx, c.ID); err != nil {
					return err
				}
				return invalidateEmail(ctx, q, c, now)
			case "deselect":
				return deselectEmail(ctx, q, c, step.Target, now, true)
			case "select":
				if _, err := q.LockKey(ctx, db.LockKeyParams{AccountID: c.ID, CredentialID: step.Target}); err != nil {
					return lookupError(err)
				}
				keys, err := emailSelections(ctx, q, c.ID)
				if err != nil {
					return err
				}
				if selected(keys, step.Target) {
					return ErrConflict
				}
				data, err := step.Begin([][]byte{step.Target})
				if err != nil {
					return err
				}
				id, err := uuid.NewV7()
				if err != nil {
					return err
				}
				return q.StartEmailChallenge(ctx, db.StartEmailChallengeParams{ID: id, AccountID: c.ID, SessionID: pgtype.UUID{Bytes: sid, Valid: true}, ChallengeHash: step.Challenge[:], Stage: "selection", BrowserHash: step.NextBrowser[:], Target: step.Target, Ceremony: data, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)})
			}
			r, err := q.LockEmailChallenge(ctx, db.LockEmailChallengeParams{AccountID: c.ID, ChallengeHash: step.Challenge[:]})
			if err != nil {
				return lookupError(err)
			}
			if r.Stage != "selection" || r.SessionID.Bytes != sid || !now.Before(r.ExpiresAt) || subtle.ConstantTimeCompare(r.BrowserHash, step.Browser[:]) != 1 {
				return ErrUnauthorized
			}
			if err = q.DeleteEmailChallenge(ctx, r.ID); err != nil {
				return err
			}
			a, _, _, err := step.Finish(r.Ceremony, r.ExpiresAt)
			if err != nil || !bytes.Equal(a.ID, r.Target) || !a.Verified {
				refusal = ErrUnauthorized
				return nil
			}
			if _, err = verifyPasskey(ctx, q, c, clock, a, r.ExpiresAt); err != nil {
				if errors.Is(err, ErrUnauthorized) || errors.Is(err, errPasskeyCounter) {
					refusal = ErrUnauthorized
					return nil
				}
				return err
			}
			active, err := q.EmailPolicy(ctx, c.ID)
			if err != nil {
				return err
			}
			return selectEmail(ctx, q, c, a.ID, now, sid, !active, step)
		})
		if err != nil {
			return err
		}
		return refusal
	}
	err := p.locked(ctx, c, func(q *db.Queries) error {
		return applyEmailLogin(ctx, q, c, clock, step, &refusal)
	})
	if err != nil {
		return err
	}
	return refusal
}

func selected(keys [][]byte, id []byte) bool {
	return slices.ContainsFunc(keys, func(key []byte) bool { return bytes.Equal(key, id) })
}

func applyEmailLogin(ctx context.Context, q *db.Queries, c Credential, clock Clock, step EmailPasskeyStep, refusal *error) error {
	r, err := q.LockEmailChallenge(ctx, db.LockEmailChallengeParams{AccountID: c.ID, ChallengeHash: step.Challenge[:]})
	if err != nil {
		return lookupError(err)
	}
	active, err := q.EmailPolicy(ctx, c.ID)
	if err != nil {
		return err
	}
	if !active || r.Stage == "selection" {
		return ErrUnauthorized
	}
	verified, err := lockEmailTarget(ctx, q, EmailSignInTarget{Account: c.Account, EmailKey: c.EmailKey})
	if err != nil {
		return err
	}
	binding := emailBinding(c.Account, verified)
	if !bytes.Equal(binding[:], r.EmailBinding) {
		return ErrUnauthorized
	}
	e, err := q.LockFactor(ctx, c.ID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if e.ConfirmedAt.Valid != r.EnrollmentID.Valid || r.EnrollmentID.Valid && r.EnrollmentID.Bytes != e.ID {
		return ErrUnauthorized
	}
	var invite invitationState
	if r.Invited {
		invite, err = (invitationWork{Queries: q}).resolve(ctx, invitationRef{kind: "session", digest: step.Challenge}, true)
		if err != nil {
			return err
		}
	}
	now := clock.Now().UTC()
	if !now.Before(r.ExpiresAt) {
		return ErrUnauthorized
	}
	if r.Invited {
		if err = invite.check(now); err != nil {
			return err
		}
	}
	keys, err := emailSelections(ctx, q, c.ID)
	if err != nil {
		return err
	}
	change := db.ChangeEmailChallengeParams{ID: r.ID, Stage: r.Stage, Target: r.Target, BrowserHash: step.NextBrowser[:], UpdatedAt: now}
	switch step.Action {
	case "recover":
		if r.Stage != "login" {
			return ErrUnauthorized
		}
		n, err := q.SpendEmailCode(ctx, db.SpendEmailCodeParams{AccountID: c.ID, CodeHash: step.Code[:], UpdatedAt: now})
		if err != nil {
			return err
		}
		if n != 1 {
			return ErrUnauthorized
		}
		change.Stage = "registration"
	case "begin":
		if r.Stage == "replacement" {
			keys = [][]byte{r.Target}
		} else if r.Stage != "login" {
			return ErrUnauthorized
		}
	case "finish", "stage":
		if subtle.ConstantTimeCompare(r.BrowserHash, step.Browser[:]) != 1 || (step.Action == "stage") != (r.Stage == "registration") {
			return ErrUnauthorized
		}
		// Commit browser consumption and failure accounting even on a refused proof.
		change.BrowserHash = nil
		change.Ceremony = r.Ceremony
		if err = q.ChangeEmailChallenge(ctx, change); err != nil {
			return err
		}
		a, key, next, err := step.Finish(r.Ceremony, r.ExpiresAt)
		if err != nil {
			*refusal = err
			return nil
		}
		if step.Action == "stage" {
			change.Stage = "replacement"
			change.Target = key.ID
			change.Ceremony = next
			change.BrowserHash = step.NextBrowser[:]
			return q.ChangeEmailChallenge(ctx, change)
		}
		if !a.Verified || e.ConfirmedAt.Valid != (step.Factor != nil) {
			*refusal = ErrUnauthorized
			return nil
		}
		if r.Stage == "replacement" {
			if key == nil || !bytes.Equal(key.ID, r.Target) || !bytes.Equal(a.ID, r.Target) {
				*refusal = ErrUnauthorized
				return nil
			}
			if key.Authenticator.SignCount != 0 && a.Count <= key.Authenticator.SignCount {
				*refusal = ErrUnauthorized
				return nil
			}
			err = a.Verify(*key)
		} else {
			if key != nil || !selected(keys, a.ID) {
				*refusal = ErrUnauthorized
				return nil
			}
			k, lockErr := q.LockKey(ctx, db.LockKeyParams{AccountID: c.ID, CredentialID: a.ID})
			if lockErr != nil {
				return lookupError(lockErr)
			}
			if k.SignCount != 0 && int64(a.Count) <= k.SignCount {
				*refusal = ErrUnauthorized
				return nil
			}
			err = a.Verify(storedKey(k))
		}
		if err != nil {
			*refusal = ErrUnauthorized
			return nil
		}
		now = clock.Now().UTC()
		if !now.Before(r.ExpiresAt) || !now.Before(step.Grant.ExpiresAt) {
			return ErrUnauthorized
		}
		if r.Invited {
			if err = invite.check(now); err != nil {
				return err
			}
		}
		if step.Factor != nil {
			if err = verifyFactor(ctx, q, e, now, step.Factor, refusal); err != nil || *refusal != nil {
				return err
			}
		}
		if key != nil {
			key.Authenticator.SignCount = a.Count
			key.Flags.BackupState = a.BackupState
			if err = savePasskey(ctx, q, c, *key, now); err != nil {
				return err
			}
			if err = q.DisableEmailPolicy(ctx, c.ID); err != nil {
				return err
			}
			if err = selectEmail(ctx, q, c, a.ID, now, uuid.Nil, true, step); err != nil {
				return err
			}
		} else {
			if err = q.UpdateKey(ctx, db.UpdateKeyParams{AccountID: c.ID, CredentialID: a.ID, SignCount: int64(a.Count), BackupState: a.BackupState, UpdatedAt: now}); err != nil {
				return err
			}
			if err = q.DeleteEmailChallenge(ctx, r.ID); err != nil {
				return err
			}
		}
		if r.Invited {
			n, err := q.TransferEmailInvitation(ctx, db.TransferEmailInvitationParams{Previous: step.Challenge[:], Replacement: step.Grant.TokenHash[:], AtTime: now, InvitationID: invite.ID})
			if err != nil {
				return err
			}
			if n != 1 {
				return ErrInvitationInvalid
			}
		}
		now = clock.Now().UTC()
		if !now.Before(r.ExpiresAt) || !now.Before(step.Grant.ExpiresAt) {
			return ErrUnauthorized
		}
		if r.Invited {
			if err = invite.check(now); err != nil {
				return err
			}
		}
		return insert(ctx, q, c.ID, step.Grant)
	default:
		return ErrInvalid
	}
	change.Ceremony, err = step.Begin(keys)
	if err != nil {
		return err
	}
	if r.Stage == "replacement" {
		var prev, next emailCeremony
		if json.Unmarshal(r.Ceremony, &prev) != nil || json.Unmarshal(change.Ceremony, &next) != nil || prev.RP != next.RP || prev.Origin != next.Origin {
			return ErrUnauthorized
		}
		next.Staged = prev.Staged
		change.Ceremony, err = json.Marshal(next)
		if err != nil {
			return err
		}
	}
	return q.ChangeEmailChallenge(ctx, change)
}
