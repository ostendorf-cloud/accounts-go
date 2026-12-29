// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/subtle"
	"time"

	"github.com/google/uuid"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

func (p postgresStore) ApplyMobile(ctx context.Context, m MobileRequest) (MobileResult, error) {
	var key db.MobileOwnerParams
	switch m.Operation {
	case MobileAuthorize:
		key.Browser = m.Input[:]
	case MobileExchange:
		key.Code = m.Input[:]
	case MobileAccess:
		key.Access = m.Input[:]
	case MobileRotate, MobileRevoke:
		key.Refresh = m.Input[:]
	default:
		return MobileResult{}, ErrInvalid
	}
	owner, err := p.schema.Queries(p.pool).MobileOwner(ctx, key)
	if err != nil {
		return MobileResult{}, lookupError(err)
	}
	c := Credential{Account{owner.ID, owner.Email}, owner.EmailKey, owner.PasswordHash}
	out := MobileResult{Credential: c, SessionID: owner.SessionID}
	admitted := m.Operation == MobileRevoke || (m.Operation == MobileRotate && owner.Rotated) || m.Admit(ctx, c.Account)
	var replay bool
	err = p.locked(ctx, c, func(q *db.Queries) error {
		live, err := q.LockMobileSession(ctx, db.LockMobileSessionParams{ID: owner.SessionID, AccountID: c.ID})
		if err != nil {
			return lookupError(err)
		}
		out.SessionHash = [32]byte(live.TokenHash)
		var grantExpiry time.Time
		var generation db.LockMobileTokenRow
		switch m.Operation {
		case MobileAuthorize:
			if subtle.ConstantTimeCompare(live.TokenHash, m.Input[:]) != 1 {
				return ErrUnauthorized
			}
			if subtle.ConstantTimeCompare(live.CsrfHash, m.CSRF[:]) != 1 {
				return ErrForbidden
			}
		case MobileExchange:
			code, err := q.TakeMobileCode(ctx, db.TakeMobileCodeParams{CodeHash: key.Code, SessionID: owner.SessionID, ClientID: m.ClientID, RedirectUri: m.RedirectURI})
			if err != nil {
				return lookupError(err)
			}
			if subtle.ConstantTimeCompare(code.Challenge, m.Challenge[:]) != 1 {
				return ErrUnauthorized
			}
			grantExpiry = code.ExpiresAt
		default:
			generation, err = q.LockMobileToken(ctx, db.LockMobileTokenParams{SessionID: owner.SessionID, Refresh: key.Refresh, Access: key.Access})
			if err != nil {
				return lookupError(err)
			}
			grantExpiry = generation.ExpiresAt
			if m.Operation == MobileAccess {
				if generation.RotatedAt.Valid {
					return ErrUnauthorized
				}
				m.ClientID = generation.ClientID
				grantExpiry = generation.AccessExpiresAt
			} else if generation.ClientID != m.ClientID {
				return ErrUnauthorized
			}
		}
		if !m.Registered(m.ClientID) {
			return ErrUnauthorized
		}
		now := m.Clock.Now().UTC().Truncate(time.Microsecond)
		if !live.ExpiresAt.After(now) || (!grantExpiry.IsZero() && !grantExpiry.After(now)) || (m.IdleTimeout > 0 && !live.LastUse.After(now.Add(-m.IdleTimeout))) {
			return ErrUnauthorized
		}
		if m.Operation == MobileRevoke || generation.RotatedAt.Valid {
			replay = m.Operation == MobileRotate
			return q.Revoke(ctx, db.RevokeParams{TokenHash: live.TokenHash, AtTime: now})
		}
		if m.Operation == MobileAuthorize {
			if err := requireRecentSignIn(ctx, q, c.ID, owner.SessionID, now, m.FreshAuthMaxAge); err != nil {
				return err
			}
		}
		if !admitted {
			return ErrForbidden
		}
		if m.IdleTimeout > 0 && now.Sub(live.LastUse) >= m.IdleTimeout/100 {
			if _, err = q.TouchSession(ctx, db.TouchSessionParams{TokenHash: live.TokenHash, AtTime: now, IdleAfter: now.Add(-m.IdleTimeout)}); err != nil {
				return err
			}
		}
		if m.Operation == MobileAccess {
			return nil
		}
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		switch m.Operation {
		case MobileAuthorize:
			if err := q.PruneMobileCodes(ctx, now); err != nil {
				return err
			}
			return q.SaveMobileCode(ctx, db.SaveMobileCodeParams{ID: id, SessionID: owner.SessionID, ClientID: m.ClientID, RedirectUri: m.RedirectURI, CodeHash: m.Code[:], Challenge: m.Challenge[:], CreatedAt: now, ExpiresAt: now.Add(2 * time.Minute)})
		case MobileExchange:
			out.SessionID, err = uuid.NewV7()
			if err != nil {
				return err
			}
			out.ExpiresAt = now.Add(m.Lifetime).Truncate(time.Microsecond)
			out.SessionHash, _ = session.Digest(session.New())
			csrf, _ := session.Digest(session.New())
			// Do not create a fresh browser authorization for the dedicated session.
			err = q.CreateSession(ctx, db.CreateSessionParams{ID: out.SessionID, AccountID: c.ID, TokenHash: out.SessionHash[:], CsrfHash: csrf[:], CreatedAt: now, ExpiresAt: out.ExpiresAt})
		case MobileRotate:
			out.ExpiresAt = live.ExpiresAt.UTC()
			err = q.RotateMobileToken(ctx, db.RotateMobileTokenParams{ID: generation.ID, AtTime: now})
		}
		if err != nil {
			return err
		}
		out.AccessExpiresAt = now.Add(10 * time.Minute)
		if out.ExpiresAt.Before(out.AccessExpiresAt) {
			out.AccessExpiresAt = out.ExpiresAt
		}
		if err := q.PruneMobilePairs(ctx, now); err != nil {
			return err
		}
		return q.SaveMobilePair(ctx, db.SaveMobilePairParams{ID: id, SessionID: out.SessionID, ClientID: m.ClientID, AccessHash: m.Access[:], RefreshHash: m.Refresh[:], CreatedAt: now, ExpiresAt: out.ExpiresAt, AccessExpiresAt: out.AccessExpiresAt})
	})
	if err != nil {
		return MobileResult{}, err
	}
	if replay {
		return MobileResult{}, ErrUnauthorized
	}
	return out, nil
}

func (p postgresStore) MobileProfileWriter(accessHash [32]byte, idleTimeout time.Duration) ProfileWriter {
	return postgresProfileWriter{p, &mobileWrite{accessHash, idleTimeout}}
}

// The session is already locked. Rotation may have retired this generation
// while the request was reading the picture.
func (m mobileWrite) check(ctx context.Context, q *db.Queries, account, id uuid.UUID, clock Clock) error {
	live, err := q.LockMobileSession(ctx, db.LockMobileSessionParams{ID: id, AccountID: account})
	if err != nil {
		return lookupError(err)
	}
	token, err := q.LockMobileToken(ctx, db.LockMobileTokenParams{SessionID: id, Access: m.access[:]})
	if err != nil {
		return lookupError(err)
	}
	now := clock.Now()
	if token.RotatedAt.Valid || !token.AccessExpiresAt.After(now) || !live.ExpiresAt.After(now) || m.idle > 0 && !live.LastUse.After(now.Add(-m.idle)) {
		return ErrUnauthorized
	}
	return nil
}
