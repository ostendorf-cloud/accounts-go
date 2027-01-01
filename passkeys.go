// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"golang.org/x/net/publicsuffix"
)

// PasskeyConfig identifies one relying party and its trusted HTTPS origins.
type PasskeyConfig struct {
	// CounterRejected runs synchronously after rollback when only the counter
	// fails for login, credential changes or deletion. The ID matches Passkey.ID
	// (unpadded base64url). A nil hook disables reports. All refusals still
	// return ErrUnauthorized.
	CounterRejected func(ctx context.Context, accountID uuid.UUID, credentialID string)
	// RequireUserVerification rejects assertions without user verification.
	RequireUserVerification       bool
	RPID, DisplayName, CookieName string
	Origins                       []string
}

type passkeyService struct {
	counterRejected func(context.Context, uuid.UUID, string)
	required        bool
	*webauthn.WebAuthn
	PasskeyStore
	cookie string
}

// WithPasskeys returns a copy with registration and discoverable login enabled.
func (s *Service) WithPasskeys(c PasskeyConfig) (*Service, error) {
	store, ok := s.cfg.Store.(PasskeyStore)
	if s.oidc != nil && s.oidc.cookie == c.CookieName {
		return nil, ErrInvalid
	}
	suffix, _ := publicsuffix.PublicSuffix(c.RPID)
	if !ok || !validDomain(c.RPID) || suffix == c.RPID && c.RPID != "localhost" || strings.TrimSpace(c.DisplayName) == "" || !valid(c.DisplayName, 1) || !hostCookie(c.CookieName) || len(c.Origins) == 0 {
		return nil, ErrInvalid
	}
	for _, origin := range c.Origins {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || origin != "https://"+u.Host || !validDomain(u.Hostname()) || u.Hostname() != c.RPID && !strings.HasSuffix(u.Hostname(), "."+c.RPID) {
			return nil, ErrInvalid
		}
		if u.Host != u.Hostname() {
			port, err := strconv.ParseUint(u.Port(), 10, 16)
			if err != nil || port == 0 {
				return nil, ErrInvalid
			}
		}
	}
	timeout := webauthn.TimeoutConfig{Timeout: 5 * time.Minute}
	w, err := webauthn.New(&webauthn.Config{RPID: c.RPID, RPDisplayName: c.DisplayName, RPOrigins: slices.Clone(c.Origins), Timeouts: webauthn.TimeoutsConfig{Registration: timeout, Login: timeout}})
	if err != nil {
		return nil, ErrInvalid
	}
	copyService := *s
	copyService.passkeys = &passkeyService{counterRejected: c.CounterRejected, required: c.RequireUserVerification, WebAuthn: w, PasskeyStore: store, cookie: c.CookieName}
	return &copyService, nil
}

func validDomain(host string) bool {
	if len(host) > 253 || net.ParseIP(host) != nil {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz0123456789-", r) {
				return false
			}
		}
	}
	return true
}

func hostCookie(name string) bool {
	suffix, ok := strings.CutPrefix(name, "__Host-")
	return ok && suffix != "" && (&http.Cookie{Name: name, Secure: true, Path: "/"}).Valid() == nil
}

// Passkey is safe to show to its owner. ID is unpadded base64url.
type Passkey struct {
	ID        string    `json:"id"`
	CreatedAt time.Time `json:"created_at"`
}

// PasskeyOptions carries browser JSON and a separate HttpOnly cookie value.
type PasskeyOptions struct {
	Options json.RawMessage `json:"-"`
	Browser string          `json:"-"`
}

func (PasskeyOptions) GoString() string { return "[passkey options]" }
func (PasskeyOptions) String() string   { return "[passkey options]" }

type passkeyUser struct {
	Account
	keys []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.ID[:] }
func (u passkeyUser) WebAuthnName() string                       { return u.Email }
func (u passkeyUser) WebAuthnDisplayName() string                { return u.Email }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.keys }

func (s *Service) supports(origin string) bool {
	return s.passkeys != nil && slices.Contains(s.passkeys.Config.RPOrigins, origin)
}

func (s *Service) begin(ctx context.Context, c Ceremony, options any, data *webauthn.SessionData, access CeremonyAccess) (PasskeyOptions, error) {
	var err error
	c.Data, err = json.Marshal(data)
	if err != nil {
		return PasskeyOptions{}, err
	}
	raw, err := json.Marshal(options)
	if err != nil {
		return PasskeyOptions{}, err
	}
	browser := session.New()
	hash, _ := session.Digest(browser)
	now := s.cfg.Clock.Now().UTC()
	c.ExpiresAt = now.Add(5 * time.Minute)
	c.RPID = s.passkeys.Config.RPID
	if err = s.passkeys.SaveCeremony(ctx, hash, c, s.cfg.Clock, access); err != nil {
		return PasskeyOptions{}, factorError(err)
	}
	return PasskeyOptions{raw, browser}, nil
}

func (s *Service) consume(ctx context.Context, browser, origin, kind string) (Ceremony, webauthn.SessionData, error) {
	var data webauthn.SessionData
	h, ok := session.Digest(browser)
	if !ok || s.passkeys == nil {
		return Ceremony{}, data, ErrUnauthorized
	}
	c, err := s.passkeys.ConsumeCeremony(ctx, h)
	if err != nil {
		return Ceremony{}, data, err
	}
	if !s.supports(origin) || c.Kind != kind || c.Origin != origin || c.RPID != s.passkeys.Config.RPID || !s.cfg.Clock.Now().Before(c.ExpiresAt) || json.Unmarshal(c.Data, &data) != nil {
		return Ceremony{}, data, ErrUnauthorized
	}
	return c, data, nil
}

// BeginRegistration excludes credentials already registered to this account.
func (s *Service) BeginRegistration(ctx context.Context, token, csrf, origin string, proof CredentialProof) (PasskeyOptions, error) {
	if !s.supports(origin) {
		return PasskeyOptions{}, ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return PasskeyOptions{}, err
	}
	auth, err := s.authorization(ctx, c, proof)
	if err != nil {
		return PasskeyOptions{}, err
	}
	id, keys, err := s.passkeys.Passkeys(ctx, c, h, s.cfg.Clock, []byte{}, 0)
	if err != nil {
		return PasskeyOptions{}, err
	}
	var exclude []protocol.CredentialDescriptor
	for _, key := range keys {
		raw, err := base64.RawURLEncoding.DecodeString(key.ID)
		if err != nil {
			return PasskeyOptions{}, err
		}
		exclude = append(exclude, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: raw})
	}
	options, data, err := s.passkeys.BeginRegistration(passkeyUser{Account: c.Account},
		webauthn.WithRegistrationOrigin(origin),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}),
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
		webauthn.WithExtensions(webauthn.WithExtensionCredProps()),
		webauthn.WithExclusions(exclude),
	)
	if err != nil {
		return PasskeyOptions{}, err
	}
	return s.begin(ctx, Ceremony{Kind: "register", Origin: origin, AccountID: c.ID, SessionID: id}, options, data, CeremonyAccess{c, h, RegisterPasskey, auth})
}

// FinishRegistration spends the ceremony and verifies the browser credential.
func (s *Service) FinishRegistration(ctx context.Context, token, csrf, origin, browser string, body []byte) (Passkey, error) {
	state, data, err := s.consume(ctx, browser, origin, "register")
	if err != nil {
		return Passkey{}, err
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return Passkey{}, err
	}
	if state.AccountID != c.ID || len(body) > 65536 {
		return Passkey{}, ErrUnauthorized
	}
	key, err := s.registrationKey(c, origin, data, body)
	if err != nil {
		return Passkey{}, err
	}
	return s.passkeys.RegisterPasskey(ctx, c, h, s.cfg.Clock, state, *key)
}

func (s *Service) registrationKey(c Credential, origin string, data webauthn.SessionData, body []byte) (*webauthn.Credential, error) {
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body)
	if err != nil || parsed.Response.CollectedClientData.Origin != origin {
		return nil, ErrUnauthorized
	}
	if props := parsed.ClientExtensionResults.CredProps; props != nil && props.RK != nil && !*props.RK {
		return nil, ErrUnauthorized
	}
	key, err := s.passkeys.CreateCredential(passkeyUser{Account: c.Account}, data, parsed)
	if err != nil || !key.Flags.UserVerified || !key.Flags.UserPresent || !bytes.Equal(key.ID, parsed.RawID) || parsed.ID != base64.RawURLEncoding.EncodeToString(key.ID) {
		return nil, ErrUnauthorized
	}
	return key, nil
}

const maxPasskeyPage = 64

// ListPasskeys returns up to limit keys in raw ID order. Set limit from 1 to 64.
// Start with an empty cursor. An empty returned cursor ends traversal.
func (s *Service) ListPasskeys(ctx context.Context, token string, limit int32, cursor string) ([]Passkey, string, error) {
	if s.passkeys == nil {
		return nil, "", ErrForbidden
	}
	if limit < 1 || limit > maxPasskeyPage {
		return nil, "", ErrInvalid
	}
	after := []byte{}
	if cursor != "" {
		var err error
		after, err = decodeCredentialID(cursor)
		if err != nil {
			return nil, "", err
		}
	}
	c, h, err := s.authorize(ctx, token, nil)
	if err != nil {
		return nil, "", err
	}
	_, keys, err := s.passkeys.Passkeys(ctx, c, h, s.cfg.Clock, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	if len(keys) > int(limit) {
		return keys[:limit], keys[limit-1].ID, nil
	}
	return keys, "", nil
}

func decodeCredentialID(id string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) == 0 || base64.RawURLEncoding.EncodeToString(raw) != id {
		return nil, ErrInvalid
	}
	return raw, nil
}

// RemovePasskey returns ErrConflict for the last sign-in method.
func (s *Service) RemovePasskey(ctx context.Context, token, csrf, id string, proof CredentialProof) error {
	if s.passkeys == nil {
		return ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	raw, err := decodeCredentialID(id)
	if err != nil {
		return err
	}
	auth, err := s.authorization(ctx, c, proof)
	if err != nil {
		return err
	}
	return factorError(s.passkeys.RemovePasskey(ctx, c, h, s.cfg.Clock, raw, s.firstFactors(), auth))
}

// BeginPasskeyLogin requests a discoverable credential without an account hint.
func (s *Service) BeginPasskeyLogin(ctx context.Context, origin string) (PasskeyOptions, error) {
	return s.beginAssertion(ctx, Ceremony{Kind: "login", Origin: origin}, CeremonyAccess{})
}

// BeginDeletionPasskey starts a fresh assertion bound to the current session.
func (s *Service) BeginDeletionPasskey(ctx context.Context, token, csrf, origin string) (PasskeyOptions, error) {
	if s.deletion == nil {
		return PasskeyOptions{}, ErrForbidden
	}
	return s.boundAssertion(ctx, token, csrf, origin, "deletion", "")
}

// BeginCredentialPasskey requests proof from an existing passkey.
func (s *Service) BeginCredentialPasskey(ctx context.Context, token, csrf, origin string, op CredentialOperation) (PasskeyOptions, error) {
	if !op.valid() {
		return PasskeyOptions{}, ErrInvalid
	}
	return s.boundAssertion(ctx, token, csrf, origin, "credential", op)
}

func (s *Service) boundAssertion(ctx context.Context, token, csrf, origin, kind string, op CredentialOperation) (PasskeyOptions, error) {
	if !s.supports(origin) {
		return PasskeyOptions{}, ErrForbidden
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return PasskeyOptions{}, err
	}
	sid, _, err := s.passkeys.Passkeys(ctx, c, h, s.cfg.Clock, nil, 1)
	if err != nil {
		return PasskeyOptions{}, err
	}
	return s.beginAssertion(ctx, Ceremony{Kind: kind, Origin: origin, AccountID: c.ID, SessionID: sid}, CeremonyAccess{Credential: c, SessionHash: h, Operation: op})
}

func (s *Service) beginAssertion(ctx context.Context, state Ceremony, access CeremonyAccess) (PasskeyOptions, error) {
	origin := state.Origin
	if !s.supports(origin) {
		return PasskeyOptions{}, ErrForbidden
	}
	if !s.cfg.Allow(ctx, "passkey") {
		return PasskeyOptions{}, ErrLimited
	}
	verification := protocol.VerificationPreferred
	if s.passkeys.required {
		verification = protocol.VerificationRequired
	}
	options, data, err := s.passkeys.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin),
		webauthn.WithUserVerification(verification))
	if err != nil {
		return PasskeyOptions{}, err
	}
	return s.begin(ctx, state, options, data, access)
}

// FinishPasskeyLogin returns a grant or a ChallengeRequired as in Login.
func (s *Service) FinishPasskeyLogin(ctx context.Context, origin, browser string, body []byte) (Grant, error) {
	state, data, err := s.consume(ctx, browser, origin, "login")
	if err != nil {
		return Grant{}, err
	}
	c, attempt, err := s.assertion(ctx, origin, state, data, body)
	if err != nil {
		return Grant{}, err
	}
	challenge := session.New()
	if s.factors != nil {
		h, _ := session.Digest(challenge)
		attempt.ChallengeHash = &h
	}
	return s.issue(ctx, true, c, func(ctx context.Context, c Credential, g Session) error {
		pending, err := s.passkeys.AuthenticatePasskey(ctx, c, s.cfg.Clock, attempt, g)
		if err != nil {
			return s.assertionError(ctx, c.ID, attempt.ID, err)
		}
		if pending {
			return &ChallengeRequired{challenge, g.CreatedAt.Add(5 * time.Minute)}
		}
		return nil
	})
}

func (s *Service) assertion(ctx context.Context, origin string, state Ceremony, data webauthn.SessionData, body []byte) (Credential, PasskeyAttempt, error) {
	return s.parseAssertion(ctx, origin, state, data, body, nil)
}

func (s *Service) parseAssertion(ctx context.Context, origin string, state Ceremony, data webauthn.SessionData, body []byte, owner *Credential) (Credential, PasskeyAttempt, error) {
	if owner == nil && !s.cfg.Allow(ctx, "passkey") {
		return Credential{}, PasskeyAttempt{}, ErrLimited
	}
	if len(body) > 65536 {
		return Credential{}, PasskeyAttempt{}, ErrUnauthorized
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil || parsed.Response.CollectedClientData.Origin != origin || parsed.ID != base64.RawURLEncoding.EncodeToString(parsed.RawID) {
		return Credential{}, PasskeyAttempt{}, ErrUnauthorized
	}
	var c Credential
	if owner != nil {
		c = *owner
	} else {
		c, err = s.passkeys.PasskeyOwner(ctx, parsed.RawID)
	}
	if err != nil {
		return Credential{}, PasskeyAttempt{}, err
	}
	auth := parsed.Response.AuthenticatorData
	if handle := parsed.Response.UserHandle; (owner == nil || handle != nil) && !bytes.Equal(handle, c.ID[:]) {
		return Credential{}, PasskeyAttempt{}, ErrUnauthorized
	}
	if !auth.Flags.UserPresent() || (owner != nil || s.passkeys.required) && !auth.Flags.UserVerified() {
		return Credential{}, PasskeyAttempt{}, ErrUnauthorized
	}
	if owner == nil && !s.cfg.Admit(ctx, c.Account) {
		return Credential{}, PasskeyAttempt{}, ErrUnauthorized
	}
	attempt := PasskeyAttempt{ID: parsed.RawID, Count: auth.Counter, Verified: auth.Flags.UserVerified(), BackupState: auth.Flags.HasBackupState(), ExpiresAt: state.ExpiresAt}
	attempt.Verify = func(key webauthn.Credential) error {
		if !bytes.Equal(parsed.RawID, key.ID) {
			return ErrUnauthorized
		}
		user := passkeyUser{c.Account, []webauthn.Credential{key}}
		var credential *webauthn.Credential
		var err error
		if owner != nil {
			if !selected(data.AllowedCredentialIDs, key.ID) {
				return ErrUnauthorized
			}
			// Validate only the locked credential from the original allow list.
			sessionData := data
			sessionData.AllowedCredentialIDs = [][]byte{key.ID}
			credential, err = s.passkeys.ValidateLogin(user, sessionData, parsed)
		} else {
			_, credential, err = s.passkeys.ValidatePasskeyLogin(func(_, _ []byte) (webauthn.User, error) {
				return user, nil
			}, data, parsed)
		}
		if err != nil {
			return ErrUnauthorized
		}
		if credential.Authenticator.CloneWarning {
			return errPasskeyCounter
		}
		return nil
	}
	return c, attempt, nil
}

var errPasskeyCounter = errors.New("passkey counter did not increase")

func (s *Service) assertionError(ctx context.Context, accountID uuid.UUID, id []byte, err error) error {
	if !errors.Is(err, errPasskeyCounter) {
		return err
	}
	if report := s.passkeys.counterRejected; report != nil {
		report(ctx, accountID, base64.RawURLEncoding.EncodeToString(id))
	}
	return ErrUnauthorized
}

// FinishDeletionPasskey returns a deletion challenge without issuing a session.
func (s *Service) FinishDeletionPasskey(ctx context.Context, token, csrf, origin, browser string, body []byte) (DeletionChallenge, error) {
	if s.deletion == nil {
		return DeletionChallenge{}, ErrForbidden
	}
	return s.finishAssertion(ctx, token, csrf, origin, browser, body, "deletion")
}

// FinishCredentialPasskey issues a one-use challenge without signing in.
func (s *Service) FinishCredentialPasskey(ctx context.Context, token, csrf, origin, browser string, body []byte) (CredentialChallenge, error) {
	result, err := s.finishAssertion(ctx, token, csrf, origin, browser, body, "credential")
	return CredentialChallenge(result), err
}

func (s *Service) finishAssertion(ctx context.Context, token, csrf, origin, browser string, body []byte, kind string) (DeletionChallenge, error) {
	state, data, consumeErr := s.consume(ctx, browser, origin, kind)
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return DeletionChallenge{}, err
	}
	if consumeErr != nil {
		return DeletionChallenge{}, consumeErr
	}
	owner, a, err := s.assertion(ctx, origin, state, data, body)
	if err != nil {
		return DeletionChallenge{}, err
	}
	if state.AccountID != c.ID || owner.ID != c.ID {
		return DeletionChallenge{}, ErrUnauthorized
	}
	challenge := session.New()
	digest, _ := session.Digest(challenge)
	a.ChallengeHash = &digest
	if kind == "credential" {
		err = s.passkeys.VerifyCredentialPasskey(ctx, c, h, s.cfg.Clock, state, a)
	} else {
		err = s.deletion.VerifyDeletionPasskey(ctx, c, h, s.cfg.Clock, state.SessionID, a)
	}
	if err != nil {
		return DeletionChallenge{}, s.assertionError(ctx, owner.ID, a.ID, err)
	}
	return DeletionChallenge{challenge, state.ExpiresAt}, nil
}
