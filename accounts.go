// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/mail"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Clock supplies the time for session creation and authorization.
type Clock interface{ Now() time.Time }

// Config requires both policies. Admit receives a proposed account at signup
// and the stored identity thereafter. Allow charges a password attempt against
// the normalized email key before expensive work. Passkey login charges
// "passkey" at begin and finish. OIDC charges "oidc" at start and callback.
// Mail requests charge the address key. Redemption charges "confirmation",
// "password_reset" or "email_sign_in". Previewing and confirming an account
// deletion by link charge "deletion". Invitations charge "invitation_create",
// "invitation_list", "invitation_revoke", "invitation_preview", "invitation_accept",
// "invitation_redeem" and "invitation_confirmation".
// Mobile confirmation and token operations charge "mobile". With mobile
// enabled, mobile admission runs before locking and can use the same pool.
// Include client identity in the limit. With mail,
// Admit must also work in a background context without a browser session.
// Invitation writes call Admit at redemption and Allow for the confirmation
// address inside a transaction. Neither may take another connection from
// the same pool during those calls.
type Config struct {
	// FreshAuthMaxAge defaults to ten minutes. Negative values are invalid.
	FreshAuthMaxAge time.Duration
	Store           Store
	Clock           Clock
	Lifetime        time.Duration
	// IdleTimeout ends inactive sessions. Zero disables activity tracking.
	IdleTimeout time.Duration
	// AllowLoopbackHTTP permits HTTP for invitation destinations and trusted
	// identity issuers on localhost, 127.0.0.0/8 and ::1. It defaults to false.
	// Enable it only on a developer’s machine, never on a server.
	AllowLoopbackHTTP bool
	Admit             func(context.Context, Account) bool
	Allow             func(context.Context, string) bool
}

// Service manages accounts and sessions. Use New to construct one.
type Service struct {
	mobile      map[string][]string
	accountURLs map[string]string
	invitations *invitationService
	profiles    *profileService
	policy      SignInPolicy
	deletion    *deletionService
	keys        *apiKeyService
	notices     *mailService
	emailLinks  EmailSignInStore
	emailKeys   EmailPasskeyStore
	oidc        *oidcService
	apple       *AppleRevocationConfig
	passkeys    *passkeyService
	cfg         Config
	factors     TOTPStore
	otp         TOTPConfig
}

// Grant contains bearer material. Do not log it or expose it in JSON.
type Grant struct {
	Account   Account
	Token     string `json:"-"`
	CSRF      string `json:"-"`
	ExpiresAt time.Time
}

// String redacts bearer values.
func (Grant) String() string { return "[session]" }

var (
	// ErrInvalid indicates invalid input.
	ErrInvalid = errors.New("invalid input")
	// ErrForbidden indicates a policy or CSRF refusal.
	ErrForbidden = errors.New("access denied")
	// ErrLimited indicates exhausted attempts.
	ErrLimited = errors.New("too many attempts")
)

// New validates the required dependencies.
func New(c Config) (*Service, error) {
	if c.FreshAuthMaxAge == 0 {
		c.FreshAuthMaxAge = 10 * time.Minute
	}
	if c.FreshAuthMaxAge < 0 || c.Store == nil || c.Clock == nil || c.Admit == nil || c.Allow == nil || c.Lifetime < time.Second {
		return nil, ErrInvalid
	}
	// A direct provider callback can finish up to five minutes after
	// authorization without checking the session for inactivity again.
	if c.IdleTimeout != 0 {
		if _, ok := c.Store.(IdleSessionStore); !ok || c.IdleTimeout < 10*time.Minute || c.IdleTimeout > c.Lifetime {
			return nil, ErrInvalid
		}
	}
	return &Service{cfg: c}, nil
}

func valid(value string, min int) bool {
	if len(value) > 800 || !utf8.ValidString(value) {
		return false
	}
	n := utf8.RuneCountInString(value)
	return n >= min && n <= 200
}

func (s *Service) attempt(ctx context.Context, email, value string, min int) (string, error) {
	if len(email) > 254 || strings.IndexByte(email, '\x00') >= 0 || !valid(value, min) {
		return "", ErrInvalid
	}
	key := strings.ToLower(strings.TrimSpace(email))
	if key == "" {
		return "", ErrInvalid
	}
	if !s.cfg.Allow(ctx, key) {
		return "", ErrLimited
	}
	return key, nil
}

// Signup creates an unverified account and its first session atomically.
func (s *Service) Signup(ctx context.Context, email, value string) (Grant, error) {
	return s.signup(ctx, email, value, nil)
}

// SignupInvited confirms an explicit invitation and creates a password account.
func (s *Service) SignupInvited(ctx context.Context, email, value string, input InvitedSignup) (Grant, error) {
	return s.signup(ctx, email, value, &input)
}

func (s *Service) signup(ctx context.Context, email, value string, input *InvitedSignup) (Grant, error) {
	if s.policy.DisablePasswordLogin || !s.canSignup(input != nil) {
		return Grant{}, ErrForbidden
	}
	key, err := s.attempt(ctx, email, value, 10)
	if err != nil {
		return Grant{}, err
	}
	email = strings.TrimSpace(email)
	if !validAddress(email) {
		return Grant{}, ErrInvalid
	}
	id, err := uuid.NewV7()
	if err != nil {
		return Grant{}, err
	}
	a := Account{id, email}
	if !s.cfg.Admit(ctx, a) {
		return Grant{}, ErrForbidden
	}
	save := s.cfg.Store.Create
	if input != nil {
		ref, err := s.invitationReference(ctx, *input)
		if err != nil {
			return Grant{}, err
		}
		save = func(ctx context.Context, c Credential, g Session) error {
			return s.invitedLogin(ctx, ref, c, g, true, func(store Store) error { return store.Create(ctx, c, g) })
		}
	}
	hash := password.Hash(value)
	return s.issue(ctx, false, Credential{a, key, &hash}, save)
}

// Login returns a session or a zero Grant and *ChallengeRequired for enrolled accounts.
func (s *Service) Login(ctx context.Context, email, value string) (Grant, error) {
	if s.policy.DisablePasswordLogin {
		return Grant{}, ErrForbidden
	}
	key, err := s.attempt(ctx, email, value, 1)
	if err != nil {
		return Grant{}, err
	}
	c, err := s.cfg.Store.Find(ctx, key)
	if err != nil && !errors.Is(err, ErrUnauthorized) {
		return Grant{}, err
	}
	if !password.Verify(c.PasswordHash, value) || err != nil {
		return Grant{}, ErrUnauthorized
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Grant{}, ErrForbidden
	}
	if s.factors != nil {
		if err := s.challenge(ctx, c); err != nil {
			return Grant{}, err
		}
	}
	return s.issue(ctx, true, c, s.cfg.Store.Issue)
}

func (s *Service) issue(ctx context.Context, notify bool, c Credential, save func(context.Context, Credential, Session) error) (Grant, error) {
	id, err := uuid.NewV7()
	if err != nil {
		return Grant{}, err
	}
	now := s.cfg.Clock.Now().UTC()
	g := Grant{c.Account, session.New(), session.New(), now.Add(s.cfg.Lifetime)}
	token, _ := session.Digest(g.Token)
	csrf, _ := session.Digest(g.CSRF)
	if err := save(ctx, c, Session{id, token, csrf, now, g.ExpiresAt}); err != nil {
		return Grant{}, err
	}
	if notify && s.notices != nil {
		s.notices.signIn(c.Account, now)
	}
	return g, nil
}

func (s *Service) authorize(ctx context.Context, token string, proof *string) (Credential, [32]byte, error) {
	return s.sessionAccount(ctx, token, proof, true)
}

func (s *Service) sessionAccount(ctx context.Context, token string, proof *string, record bool) (Credential, [32]byte, error) {
	h, ok := session.Digest(token)
	if !ok {
		return Credential{}, h, ErrUnauthorized
	}
	now := s.cfg.Clock.Now()
	var c Credential
	var expected [32]byte
	var last time.Time
	var err error
	var idle IdleSessionStore
	if s.cfg.IdleTimeout == 0 {
		c, expected, err = s.cfg.Store.Active(ctx, h, now)
	} else {
		idle = s.cfg.Store.(IdleSessionStore)
		c, expected, last, err = idle.ActiveSession(ctx, h, now, now.Add(-s.cfg.IdleTimeout))
	}
	if err != nil {
		return Credential{}, h, err
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Credential{}, h, ErrForbidden
	}
	if proof != nil {
		got, ok := session.Digest(*proof)
		if !ok || subtle.ConstantTimeCompare(got[:], expected[:]) != 1 {
			return Credential{}, h, ErrForbidden
		}
	}
	if record && idle != nil && now.Sub(last) >= s.cfg.IdleTimeout/100 {
		now = s.cfg.Clock.Now()
		if err = idle.TouchSession(ctx, h, now, now.Add(-s.cfg.IdleTimeout)); err != nil {
			return Credential{}, h, err
		}
	}
	return c, h, nil
}

// CurrentPassive checks the session without extending its idle deadline.
// Use it for automatic polling and event streams.
func (s *Service) CurrentPassive(ctx context.Context, token string) (Account, error) {
	c, _, err := s.sessionAccount(ctx, token, nil, false)
	return c.Account, err
}

// Current returns the admitted account behind a live session.
func (s *Service) Current(ctx context.Context, token string) (Account, error) {
	c, _, err := s.authorize(ctx, token, nil)
	return c.Account, err
}

// Logout revokes one session after checking its CSRF proof.
func (s *Service) Logout(ctx context.Context, token, csrf string) error {
	_, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	return s.cfg.Store.Revoke(ctx, h, s.cfg.Clock.Now())
}

// ChangePassword sets or replaces the password and ends all sessions.
func (s *Service) ChangePassword(ctx context.Context, token, csrf, next string, proof CredentialProof) error {
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	if !valid(next, 10) {
		return ErrInvalid
	}
	if proof == (CredentialProof{}) && !s.cfg.Allow(ctx, c.EmailKey) {
		return ErrLimited
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return err
	}
	return factorError(s.cfg.Store.ReplacePassword(ctx, c, h, password.Hash(next), s.cfg.Clock, a))
}

func validAddress(email string) bool {
	for _, r := range email {
		if r > unicode.MaxASCII && unicode.ToLower(r) <= unicode.MaxASCII {
			return false
		}
	}
	addr, err := mail.ParseAddress(email)
	at := strings.LastIndex(email, "@")
	return len(email) <= 254 && !strings.ContainsRune(email, 0) && err == nil && addr.Address == email && at > 0 && strings.Contains(email[at:], ".")
}

// SignInPolicy controls login and account creation across the installation.
type SignInPolicy struct {
	SignupMode           SignupMode
	DisablePasswordLogin bool
	DisableSignup        bool
	// EmailSignIn reports effective availability to FinishChallenge. WithSignInPolicy ignores this field.
	EmailSignIn bool
}

// WithSignInPolicy returns a copy. Apply it after configuring email sign-in, passkeys and providers.
func (s *Service) WithSignInPolicy(policy SignInPolicy) (*Service, error) {
	if policy.SignupMode != "" && !policy.SignupMode.Valid() || policy.DisableSignup && policy.SignupMode != "" && policy.SignupMode != SignupClosed || policy.SignupMode == SignupInvitationOnly && s.invitations == nil {
		return nil, ErrInvalid
	}
	if policy.DisablePasswordLogin && s.emailLinks == nil && s.passkeys == nil && (s.oidc == nil || len(s.oidc.usableIssuers(s.cfg.Clock.Now())) == 0) {
		return nil, ErrInvalid
	}
	copyService := *s
	policy.EmailSignIn = false
	copyService.policy = policy
	return &copyService, nil
}

func (s *Service) firstFactors() FirstFactors {
	f := FirstFactors{EmailSignIn: s.emailLinks != nil, Password: !s.policy.DisablePasswordLogin, Passkey: s.passkeys != nil}
	if s.oidc != nil {
		f.Issuers = s.oidc.usableIssuers
		f.UsableIssuer = s.oidc.usableIssuer
	}
	return f
}

// OfferedMethods describes the public installation settings.
type (
	OfferedMethods = api.OfferedMethods
	// AccountMethods describes credentials and one page of linked identities.
	AccountMethods = api.AccountMethods
)

func (p *provider) label() api.SignInProvider {
	return api.SignInProvider{Id: p.ID, DisplayName: p.DisplayName, Kind: new(p.kind())}
}

// SignInMethods reports local configuration without inspecting a session.
func (s *Service) SignInMethods() OfferedMethods {
	f := s.firstFactors()
	out := OfferedMethods{EmailSignIn: f.EmailSignIn, Password: f.Password, Passkey: f.Passkey, Signup: s.canSignup(false), SignupMode: s.signupMode(), PasswordReset: s.notices != nil && s.notices.PasswordReset, Providers: []api.SignInProvider{}}
	if s.oidc != nil {
		now := s.cfg.Clock.Now()
		for _, p := range s.oidc.providers {
			if p.usable(now) {
				out.Providers = append(out.Providers, p.label())
			}
		}
		sort.Slice(out.Providers, func(i, j int) bool { return out.Providers[i].Id < out.Providers[j].Id })
	}
	return out
}

func pageDigest(limit int32, cursor string) ([]byte, error) {
	if limit < 1 || limit > maxPasskeyPage || cursor != "" && len(cursor) != 64 {
		return nil, ErrInvalid
	}
	after, err := hex.DecodeString(cursor)
	if err != nil || cursor != strings.ToLower(cursor) {
		return nil, ErrInvalid
	}
	return after, nil
}

// AccountSignInMethods returns a snapshot. Use a limit of 1 to 64 and
// an empty cursor for the first page. Removability can change before unlink.
func (s *Service) AccountSignInMethods(ctx context.Context, token string, limit int32, cursor string) (AccountMethods, error) {
	return s.accountSignInMethods(ctx, s.browserAuth(token, nil), limit, cursor)
}

func (s *Service) accountSignInMethods(ctx context.Context, auth accountAuth, limit int32, cursor string) (AccountMethods, error) {
	return s.methods(ctx, auth, limit, cursor, nil)
}

func (s *Service) methods(ctx context.Context, auth accountAuth, limit int32, cursor string, extended *ExtendedAccountMethods) (AccountMethods, error) {
	var out AccountMethods
	after, err := pageDigest(limit, cursor)
	if err != nil {
		return out, err
	}
	c, h, err := auth(ctx)
	if err != nil {
		return out, err
	}
	var m MethodSnapshot
	if extended != nil {
		var keys [][]byte
		m, extended.EmailPasskeyEnabled, keys, err = s.emailKeys.EmailPasskeySnapshot(ctx, c.ID, h, s.cfg.Clock, s.firstFactors(), limit, after)
		for _, id := range keys {
			extended.EmailPasskeyIDs = append(extended.EmailPasskeyIDs, base64.RawURLEncoding.EncodeToString(id))
		}
	} else {
		m, err = s.cfg.Store.SignInSnapshot(ctx, c.ID, h, s.cfg.Clock, s.firstFactors(), limit, after)
	}
	if err != nil {
		return out, err
	}
	out.PasswordSet = m.PasswordSet
	out.TotpEnabled = m.TOTPEnabled
	out.RecoveryCodesRemaining = m.RecoveryCodesRemaining
	out.Identities.NextCursor = hex.EncodeToString(m.Next)
	out.Identities.Items = make([]api.LinkedIdentity, 0, len(m.Links))
	for _, link := range m.Links {
		item := api.LinkedIdentity{Subject: link.Subject, Email: link.Email, LinkedAt: link.LinkedAt.UTC()}
		if destination, ok := s.ProviderAccountURL(link.Issuer); ok {
			item.AccountUrl = &destination
		}
		if p := s.oidc.providerFor(link.Issuer); p != nil {
			if p.alias() {
				item.Issuer = &link.Issuer
			}
			label := p.label()
			item.Provider = &label
			item.Removable = m.Remains(slices.Contains(m.Issuers, link.Issuer))
		}
		out.Identities.Items = append(out.Identities.Items, item)
	}
	return out, nil
}

// SessionPage contains only public timestamps and the current-session marker.
type (
	SessionPage = api.SessionPage
	SessionInfo = api.SessionInfo
)

// ListSessions returns live sessions without refreshing the idle deadline.
func (s *Service) ListSessions(ctx context.Context, token string, limit int32, cursor string) (SessionPage, error) {
	store, ok := s.cfg.Store.(SessionManagementStore)
	after, err := pageDigest(limit, cursor)
	if !ok || err != nil {
		return SessionPage{}, ErrInvalid
	}
	c, h, err := s.sessionAccount(ctx, token, nil, false)
	if err != nil {
		return SessionPage{}, err
	}
	return store.SessionSnapshot(ctx, c.ID, h, s.cfg.Clock, s.cfg.IdleTimeout, limit, after)
}

// LogoutAll ends every local session without revoking API keys.
func (s *Service) LogoutAll(ctx context.Context, token, csrf string) error {
	store, ok := s.cfg.Store.(SessionManagementStore)
	if !ok {
		return ErrInvalid
	}
	c, h, err := s.sessionAccount(ctx, token, &csrf, false)
	if err != nil {
		return err
	}
	return store.RevokeSessions(ctx, c, h, s.cfg.Clock, s.cfg.IdleTimeout)
}

// LogoutOthers ends other browser and phone sessions, keeping the caller and API keys.
func (s *Service) LogoutOthers(ctx context.Context, token, csrf string) error {
	store, ok := s.cfg.Store.(LogoutOthersStore)
	if !ok {
		return ErrInvalid
	}
	c, h, err := s.sessionAccount(ctx, token, &csrf, false)
	if err != nil {
		return err
	}
	return store.RevokeOtherSessions(ctx, c, h, s.cfg.Clock, s.cfg.IdleTimeout)
}

var staticDestination = regexp.MustCompile(`^https://([[:alnum:]._-]+|\[[0-9A-Fa-f:.]+\])(:[0-9]+)?(/[^?#[:space:][:cntrl:]\\]*)?$`)

func validDestination(raw string) bool {
	return len(raw) <= 2048 && staticDestination.MatchString(raw) && secureURL(raw)
}

// WithProviderAccountURLs copies trusted account destinations by exact issuer.
// No provider discovery or alias expansion takes place.
func (s *Service) WithProviderAccountURLs(destinations map[string]string) (*Service, error) {
	next := *s
	next.accountURLs = make(map[string]string, len(destinations))
	for issuer, destination := range destinations {
		if !allowedURL(issuer, s.cfg.AllowLoopbackHTTP) || !validDestination(destination) {
			return nil, ErrInvalid
		}
		next.accountURLs[issuer] = destination
	}
	return &next, nil
}

// ProviderAccountURL looks up a verified linked issuer for a trusted adapter.
func (s *Service) ProviderAccountURL(issuer string) (string, bool) {
	dest, ok := s.accountURLs[issuer]
	return dest, ok
}
