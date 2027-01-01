// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"github.com/ostendorf-cloud/accounts-go/internal/totp"
)

// WithEmailPasskeyFactor enables explicit selection after WithEmailSignIn and WithPasskeys.
func (s Service) WithEmailPasskeyFactor() (*Service, error) {
	keys, ok := s.cfg.Store.(EmailPasskeyStore)
	if !ok || s.emailLinks == nil || s.passkeys == nil {
		return nil, ErrInvalid
	}
	s.emailKeys = keys
	return &s, nil
}

// ExtendedAccountMethods adds the email policy without changing AccountMethods.
type ExtendedAccountMethods struct {
	AccountMethods
	EmailPasskeyEnabled bool     `json:"email_passkey_enabled"`
	EmailPasskeyIDs     []string `json:"email_passkey_ids"`
}

// AccountSignInMethodsWithEmailPasskeys returns both sets of methods in one snapshot.
func (s *Service) AccountSignInMethodsWithEmailPasskeys(ctx context.Context, token string, limit int32, cursor string) (ExtendedAccountMethods, error) {
	return s.extendedMethods(ctx, s.browserAuth(token, nil), limit, cursor)
}

func (s *Service) extendedMethods(ctx context.Context, auth accountAuth, limit int32, cursor string) (ExtendedAccountMethods, error) {
	out := ExtendedAccountMethods{EmailPasskeyIDs: []string{}}
	if s.emailKeys == nil {
		return out, ErrInvalid
	}
	var err error
	out.AccountMethods, err = s.methods(ctx, auth, limit, cursor, &out)
	return out, err
}

// EmailPasskeyRequired carries no session authority.
type EmailPasskeyRequired struct {
	Challenge    string `json:"-"`
	ExpiresAt    time.Time
	TOTPRequired bool
}

func (EmailPasskeyRequired) Error() string    { return "email passkey required" }
func (EmailPasskeyRequired) GoString() string { return "[email passkey challenge]" }

type emailCeremony struct {
	Origin, RP string
	Data       webauthn.SessionData
	Staged     *webauthn.Credential
}

func emailCode(h [32]byte) [32]byte { return sha256.Sum256(append([]byte("email-passkey:"), h[:]...)) }

func (s *Service) discardEmailCeremony(ctx context.Context, browser string) error {
	h, ok := session.Digest(browser)
	if !ok || s.emailKeys == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return s.emailKeys.DiscardEmailCeremony(ctx, h, s.cfg.Clock)
}

func (s *Service) finishEmailStep(ctx context.Context, action, token, csrf, challenge, origin, browser string, body []byte, proof Proof) (PasskeyOptions, Grant, RecoveryCodes, error) {
	options, grant, codes, err := s.emailStep(ctx, EmailPasskeyStep{Action: action}, token, csrf, challenge, origin, browser, body, proof)
	if err != nil && s.supports(origin) {
		if discardErr := s.discardEmailCeremony(ctx, browser); discardErr != nil {
			return PasskeyOptions{}, Grant{}, RecoveryCodes{}, discardErr
		}
	}
	return options, grant, codes, err
}

func (s *Service) emailStep(ctx context.Context, step EmailPasskeyStep, token, csrf, challenge, origin, browser string, body []byte, proof Proof) (PasskeyOptions, Grant, RecoveryCodes, error) {
	var options PasskeyOptions
	var grant Grant
	var codes RecoveryCodes
	var c Credential
	var err error
	if s.emailKeys == nil {
		return options, grant, codes, ErrInvalid
	}
	if !s.cfg.Allow(ctx, "passkey") {
		return options, grant, codes, ErrLimited
	}
	settings := step.Action == "select" || step.Action == "confirm" || step.Action == "disable" || step.Action == "deselect"
	if settings {
		c, step.SessionHash, err = s.authorize(ctx, token, &csrf)
		step.MaxAge = s.cfg.FreshAuthMaxAge
	} else {
		var ok bool
		step.Challenge, ok = session.Digest(challenge)
		if !ok {
			return options, grant, codes, ErrInvalid
		}
		c, err = s.emailKeys.EmailPasskeyOwner(ctx, step.Challenge)
	}
	if err != nil {
		return options, grant, codes, err
	}
	if step.Action == "disable" || step.Action == "deselect" {
		return options, grant, codes, s.emailKeys.ApplyEmailPasskey(ctx, c, s.cfg.Clock, step)
	}
	if !s.supports(origin) {
		return options, grant, codes, ErrForbidden
	}
	if step.Action == "confirm" || step.Action == "stage" || step.Action == "finish" {
		var ok bool
		step.Browser, ok = session.Digest(browser)
		if !ok || len(body) > 65536 {
			return options, grant, codes, ErrUnauthorized
		}
		if settings {
			step.Challenge = step.Browser
		}
	}
	if step.Action == "finish" {
		if !s.cfg.Admit(ctx, c.Account) {
			return options, grant, codes, ErrForbidden
		}
		if proof != (Proof{}) {
			if s.factors == nil || proof.validate() != nil {
				return options, grant, codes, ErrInvalid
			}
			step.Factor = s.verifier(c, proof)
		}
	}
	step.Codes = func() [][32]byte {
		raw, hashes := totp.Codes()
		codes = RecoveryCodes{raw}
		for i, h := range hashes {
			hashes[i] = emailCode(h)
		}
		return hashes
	}
	if step.Action != "confirm" && step.Action != "finish" {
		options.Browser = session.New()
		step.NextBrowser, _ = session.Digest(options.Browser)
		if settings {
			step.Challenge = step.NextBrowser
		}
	}
	step.Begin = func(ids [][]byte) ([]byte, error) {
		return s.emailOptions(c, origin, ids, step.Action == "recover", nil, &options)
	}
	step.Finish = func(raw []byte, expiry time.Time) (PasskeyAttempt, *webauthn.Credential, []byte, error) {
		var state emailCeremony
		if json.Unmarshal(raw, &state) != nil || state.Origin != origin || state.RP != s.passkeys.Config.RPID {
			return PasskeyAttempt{}, nil, nil, ErrUnauthorized
		}
		if step.Action == "stage" {
			key, err := s.registrationKey(c, origin, state.Data, body)
			if err != nil {
				return PasskeyAttempt{}, nil, nil, err
			}
			next, err := s.emailOptions(c, origin, [][]byte{key.ID}, false, key, &options)
			return PasskeyAttempt{}, key, next, err
		}
		_, attempt, err := s.parseAssertion(ctx, origin, Ceremony{ExpiresAt: expiry}, state.Data, body, &c)
		return attempt, state.Staged, nil, err
	}
	save := func(ctx context.Context, c Credential, g Session) error {
		step.Grant = g
		return s.emailKeys.ApplyEmailPasskey(ctx, c, s.cfg.Clock, step)
	}
	if step.Action == "finish" {
		grant, err = s.issue(ctx, true, c, save)
	} else {
		err = save(ctx, c, Session{})
	}
	if err != nil {
		return PasskeyOptions{}, Grant{}, RecoveryCodes{}, factorError(err)
	}
	return options, grant, codes, nil
}

func (s *Service) emailOptions(c Credential, origin string, ids [][]byte, registration bool, key *webauthn.Credential, out *PasskeyOptions) ([]byte, error) {
	var options any
	var data *webauthn.SessionData
	var err error
	if registration {
		options, data, err = s.passkeys.BeginRegistration(passkeyUser{Account: c.Account}, webauthn.WithRegistrationOrigin(origin), webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{UserVerification: protocol.VerificationRequired}), webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired), webauthn.WithConveyancePreference(protocol.PreferNoAttestation), webauthn.WithExtensions(webauthn.WithExtensionCredProps()))
	} else {
		if len(ids) == 0 {
			return nil, ErrUnauthorized
		}
		var request *protocol.CredentialAssertion
		request, data, err = s.passkeys.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin), webauthn.WithUserVerification(protocol.VerificationRequired))
		if err == nil {
			for _, id := range ids {
				request.Response.AllowedCredentials = append(request.Response.AllowedCredentials, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
			}
			options = request
		}
	}
	if err != nil {
		return nil, err
	}
	out.Options, err = json.Marshal(options)
	if err != nil {
		return nil, err
	}
	return json.Marshal(emailCeremony{origin, s.passkeys.Config.RPID, *data, key})
}

// BeginEmailPasskeySelection requests verification of one registered credential.
func (s *Service) BeginEmailPasskeySelection(ctx context.Context, token, csrf, origin, id string) (PasskeyOptions, error) {
	raw, err := decodeCredentialID(id)
	if err != nil {
		return PasskeyOptions{}, err
	}
	v, _, _, err := s.emailStep(ctx, EmailPasskeyStep{Action: "select", Target: raw}, token, csrf, "", origin, "", nil, Proof{})
	return v, err
}

// FinishEmailPasskeySelection returns codes only on first activation.
func (s *Service) FinishEmailPasskeySelection(ctx context.Context, token, csrf, origin, browser string, body []byte) (RecoveryCodes, error) {
	_, _, codes, err := s.finishEmailStep(ctx, "confirm", token, csrf, "", origin, browser, body, Proof{})
	return codes, err
}

// DeselectEmailPasskey keeps the standalone credential.
func (s *Service) DeselectEmailPasskey(ctx context.Context, token, csrf, id string) error {
	raw, err := decodeCredentialID(id)
	if err != nil {
		return err
	}
	_, _, _, err = s.emailStep(ctx, EmailPasskeyStep{Action: "deselect", Target: raw}, token, csrf, "", "", "", nil, Proof{})
	return err
}

// DisableEmailPasskeys removes the policy and its codes.
func (s *Service) DisableEmailPasskeys(ctx context.Context, token, csrf string) error {
	_, _, _, err := s.emailStep(ctx, EmailPasskeyStep{Action: "disable"}, token, csrf, "", "", "", nil, Proof{})
	return err
}

// BeginEmailPasskeyLogin requests an assertion within the original deadline.
func (s *Service) BeginEmailPasskeyLogin(ctx context.Context, challenge, origin string) (PasskeyOptions, error) {
	v, _, _, err := s.emailStep(ctx, EmailPasskeyStep{Action: "begin"}, "", "", challenge, origin, "", nil, Proof{})
	return v, err
}

// BeginEmailPasskeyRecovery spends a dedicated code for replacement registration.
func (s *Service) BeginEmailPasskeyRecovery(ctx context.Context, challenge, origin, code string) (PasskeyOptions, error) {
	h, ok := totp.Hash(code)
	if !ok {
		return PasskeyOptions{}, ErrInvalid
	}
	v, _, _, err := s.emailStep(ctx, EmailPasskeyStep{Action: "recover", Code: emailCode(h)}, "", "", challenge, origin, "", nil, Proof{})
	return v, err
}

// FinishEmailPasskeyRecovery stages a new credential and requests its assertion.
func (s *Service) FinishEmailPasskeyRecovery(ctx context.Context, challenge, origin, browser string, body []byte) (PasskeyOptions, error) {
	v, _, _, err := s.finishEmailStep(ctx, "stage", "", "", challenge, origin, browser, body, Proof{})
	return v, err
}

// FinishEmailPasskeyLogin issues a session and returns new codes only after replacement.
func (s *Service) FinishEmailPasskeyLogin(ctx context.Context, challenge, origin, browser string, body []byte, proof Proof) (Grant, RecoveryCodes, error) {
	_, g, codes, err := s.finishEmailStep(ctx, "finish", "", "", challenge, origin, browser, body, proof)
	return g, codes, err
}
