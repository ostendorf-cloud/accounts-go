// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

// Account contains only the public identity.
type Account struct {
	ID    uuid.UUID
	Email string
}

// Credential includes private login data. A nil hash means no password.
type Credential struct {
	Account
	EmailKey     string
	PasswordHash *string `json:"-"`
}

// Session contains digests only. The store binds it to the supplied account.
type Session struct {
	ID                   uuid.UUID
	TokenHash, CSRFHash  [32]byte
	CreatedAt, ExpiresAt time.Time
}

// Store implementations return ErrUnauthorized for absent, stale or inactive
// credentials and ErrConflict for duplicate email keys. Create inserts both
// records atomically. Issue and ReplacePassword lock the active account and
// compare its hash with the supplied snapshot. ReplacePassword also checks
// the authorizing session and revokes all sessions in the same transaction.
type Store interface {
	Create(context.Context, Credential, Session) error
	Find(context.Context, string) (Credential, error)
	Issue(context.Context, Credential, Session) error
	Active(context.Context, [32]byte, time.Time) (Credential, [32]byte, error)
	Revoke(context.Context, [32]byte, time.Time) error
	ReplacePassword(context.Context, Credential, [32]byte, string, time.Time) error
}

var (
	// ErrUnauthorized hides which credential failed.
	ErrUnauthorized = errors.New("authentication required")
	// ErrConflict indicates an existing email key.
	ErrConflict = errors.New("email unavailable")
)
