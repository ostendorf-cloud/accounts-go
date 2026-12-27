// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"time"

	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// ErrFreshAuthenticationRequired asks the caller to retry with CredentialProof.
var ErrFreshAuthenticationRequired = errors.New("fresh authentication required")

// CredentialOperation limits a challenge to one kind of write.
type CredentialOperation string

// Operations accepted by BeginCredentialPasskey and StartCredentialOIDC.
const (
	RegisterPasskey CredentialOperation = "register_passkey"
	RemovePasskey   CredentialOperation = "remove_passkey"
	LinkOIDC        CredentialOperation = "link_oidc"
	UnlinkOIDC      CredentialOperation = "unlink_oidc"
	ChangePassword  CredentialOperation = "change_password"
	SetupTOTP       CredentialOperation = "setup_totp"
	DisableTOTP     CredentialOperation = "disable_totp"
	RegenerateCodes CredentialOperation = "regenerate_codes"
	CreateAPIKey    CredentialOperation = "create_api_key"
)

func (op CredentialOperation) valid() bool {
	switch op {
	case RegisterPasskey, RemovePasskey, LinkOIDC, UnlinkOIDC, ChangePassword, SetupTOTP, DisableTOTP, RegenerateCodes, CreateAPIKey:
		return true
	}
	return false
}

// CredentialProof supplies one existing credential and any required second
// factor. Its zero value requests the recent full sign-in check.
type CredentialProof DeletionProof

func (CredentialProof) String() string   { return "[credential proof]" }
func (CredentialProof) GoString() string { return "[credential proof]" }

// CredentialChallenge is returned by FinishCredentialPasskey or as an
// error from CompleteOIDC. Use it once in the original session.
type CredentialChallenge DeletionChallenge

func (CredentialChallenge) Error() string    { return "credential confirmation required" }
func (CredentialChallenge) GoString() string { return "[credential challenge]" }

// Authorization carries the service's password check or challenge digest.
// Under the account and session locks, recheck the credential snapshot,
// full sign-in age or challenge binding and current factor policy. Spend
// proof atomically with the operation. Commit failed factor attempts alone.
type Authorization struct {
	MaxAge    time.Duration
	Password  bool
	Challenge *[32]byte
	Factor    FactorVerifier
}

func (s *Service) authorization(ctx context.Context, c Credential, p CredentialProof) (Authorization, error) {
	var a Authorization
	if p == (CredentialProof{}) {
		a.MaxAge = s.cfg.FreshAuthMaxAge
		return a, nil
	}
	if (p.Password == "") == (p.Challenge == "") || p.Password != "" && !valid(p.Password, 1) {
		return a, ErrInvalid
	}
	if p.Factor != (Proof{}) {
		if err := p.Factor.validate(); err != nil {
			return a, err
		}
		if s.factors == nil {
			return a, ErrUnauthorized
		}
		a.Factor = s.verifier(c, p.Factor)
	}
	if !s.cfg.Allow(ctx, c.EmailKey) {
		return a, ErrLimited
	}
	if p.Challenge != "" {
		d, ok := session.Digest(p.Challenge)
		if !ok {
			return a, ErrInvalid
		}
		a.Challenge = &d
	} else if !password.Verify(c.PasswordHash, p.Password) {
		return a, ErrUnauthorized
	} else {
		a.Password = true
	}
	return a, nil
}
