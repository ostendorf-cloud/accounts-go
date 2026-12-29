// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"golang.org/x/oauth2"
)

const (
	appleIssuer   = "https://appleid.apple.com"
	googleIssuer  = "https://accounts.google.com"
	kindKeycloak  = "keycloak"
	microsoftBase = "https://login.microsoftonline.com/"
)

// OIDCProvider names a trusted discovery issuer and fixed callback. Use
// client_secret_basic or client_secret_post. For Apple supply the public
// key for the ES256 client secret. Never log the secret.
type OIDCProvider struct {
	// TrustEmail lets this provider prove the address of a matching invitation at signup.
	TrustEmail                                    bool
	MicrosoftTenants                              []string // Optional canonical tenant UUIDs for Microsoft v2.0.
	DisplayName                                   string
	Kind                                          string // Optional. Set keycloak for a Keycloak realm.
	ID, Issuer, ClientID, RedirectURI, AuthMethod string
	ClientSecret                                  string `json:"-"`
	AppleKey                                      *ecdsa.PublicKey
}

func (OIDCProvider) GoString() string { return "[OIDC provider]" }
func (OIDCProvider) String() string   { return "[OIDC provider]" }

type oidcService struct {
	OIDCStore
	returns   OIDCReturnStore
	landing   string
	providers map[string]*provider
	cookie    string
	client    *http.Client
}

func (s *oidcService) usableIssuers(now time.Time) []string {
	var issuers []string
	for _, p := range s.providers {
		if p.usable(now) {
			issuers = append(issuers, p.Issuer)
		}
	}
	return issuers
}

type provider struct {
	profileScope bool
	OIDCProvider
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	tenant   string
	binding  [32]byte
}

// kind is presentation only. Keep it out of binding, so that a change does
// not invalidate sign-ins in progress.
func (p *provider) kind() string {
	switch {
	case p.Issuer == googleIssuer:
		return "google"
	case p.Issuer == appleIssuer:
		return "apple"
	case p.tenant != "":
		return "microsoft"
	case p.Kind != "":
		return p.Kind
	default:
		return "oidc"
	}
}

func secureURL(raw string) bool { return allowedURL(raw, false) }

func allowedURL(raw string, allowLoopback bool) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	schemeOK := u.Scheme == "https" || allowLoopback && u.Scheme == "http" && loopbackAuthority(u, false)
	return schemeOK && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(raw, "?#\\") && (u.Path == "" || strings.TrimSuffix(u.Path, "/") == path.Clean(u.Path) || u.Path == "/") && u.RawPath == "" && u.String() == raw
}

func (p OIDCProvider) usable(now time.Time) bool {
	if p.Issuer != appleIssuer {
		return p.AppleKey == nil
	}
	if p.AppleKey == nil || p.AuthMethod != "client_secret_post" {
		return false
	}
	c := new(jwt.RegisteredClaims)
	_, err := jwt.ParseWithClaims(p.ClientSecret, c, func(*jwt.Token) (any, error) { return p.AppleKey, nil },
		jwt.WithValidMethods([]string{"ES256"}), jwt.WithAudience(appleIssuer), jwt.WithSubject(p.ClientID), jwt.WithIssuedAt(), jwt.WithExpirationRequired(), jwt.WithTimeFunc(func() time.Time { return now }))
	return err == nil && c.Issuer != "" && c.IssuedAt != nil && c.ExpiresAt.Sub(c.IssuedAt.Time) <= 180*24*time.Hour
}

// WithOIDC discovers the trusted providers and returns a configured copy.
// Configure each issuer once. Use a distinct __Host- cookie for all attempts.
func (s *Service) WithOIDC(ctx context.Context, cookie string, providers ...OIDCProvider) (*Service, error) {
	store, ok := s.cfg.Store.(OIDCStore)
	if s.profiles != nil && s.profiles.seed == nil || !ok || len(providers) == 0 || !hostCookie(cookie) || s.passkeys != nil && s.passkeys.cookie == cookie {
		return nil, ErrInvalid
	}
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if supplied, ok := ctx.Value(oauth2.HTTPClient).(*http.Client); ok && supplied != nil {
		client.Transport = supplied.Transport
	}
	registry := &oidcService{OIDCStore: store, providers: make(map[string]*provider), cookie: cookie, client: client}

	for _, c := range providers {
		if strings.TrimSpace(c.DisplayName) == "" {
			c.DisplayName = c.ID
		}
		if registry.providers[c.ID] != nil {
			return nil, ErrInvalid
		}
		p, err := discover(oidc.ClientContext(ctx, client), c, s.cfg.Clock)
		if err != nil {
			return nil, err
		}
		if p.alias() {
			if _, ok := store.(TenantStore); !ok {
				return nil, ErrInvalid
			}
		}
		for _, other := range registry.providers {
			if p.overlaps(other) {
				return nil, ErrInvalid
			}
		}
		registry.providers[c.ID] = p

	}
	copyService := *s
	copyService.oidc = registry
	return &copyService, nil
}

func discover(ctx context.Context, c OIDCProvider, clock Clock) (*provider, error) {
	if !regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$").MatchString(c.ID) || !secureURL(c.Issuer) || !secureURL(c.RedirectURI) || !strings.HasSuffix(c.RedirectURI, "/v1/oidc/"+c.ID+"/callback") || strings.TrimSpace(c.ClientID) == "" || strings.TrimSpace(c.ClientSecret) == "" || !c.usable(clock.Now()) {
		return nil, ErrInvalid
	}
	style := oauth2.AuthStyleInHeader
	if c.AuthMethod == "client_secret_post" {
		style = oauth2.AuthStyleInParams
	} else if c.AuthMethod != "client_secret_basic" {
		return nil, ErrInvalid
	}
	p := &provider{OIDCProvider: c}
	u, _ := url.Parse(c.Issuer)
	switch strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) {
	case "appleid.apple.com":
		if c.Issuer != appleIssuer {
			return nil, ErrInvalid
		}
	case "login.microsoftonline.com":
		if err := p.configureTenant(); err != nil {
			return nil, err
		}
		if p.alias() {
			ctx = oidc.InsecureIssuerURLContext(ctx, p.metadataIssuer())
		}
	}
	if p.tenant == "" && c.MicrosoftTenants != nil {
		return nil, ErrInvalid
	}
	if c.Kind != "" && (c.Kind != kindKeycloak || p.kind() != kindKeycloak) {
		return nil, ErrInvalid
	}
	d, err := oidc.NewProvider(ctx, c.Issuer)
	if err != nil {
		return nil, ErrInvalid
	}
	var meta struct {
		Issuer     string
		Scopes     json.RawMessage `json:"scopes_supported"`
		Keys       string          `json:"jwks_uri"`
		Methods    []string        `json:"code_challenge_methods_supported"`
		Auth       []string        `json:"token_endpoint_auth_methods_supported"`
		Algorithms []string        `json:"id_token_signing_alg_values_supported"`
	}
	ep := d.Endpoint()
	if d.Claims(&meta) != nil || meta.Issuer != p.metadataIssuer() || !secureURL(meta.Keys) || !secureURL(ep.AuthURL) || !secureURL(ep.TokenURL) {
		return nil, ErrInvalid
	}
	if c.Issuer != appleIssuer && meta.Methods != nil && !slices.Contains(meta.Methods, "S256") ||
		meta.Auth != nil && !slices.Contains(meta.Auth, c.AuthMethod) ||
		meta.Algorithms != nil && !slices.Contains(meta.Algorithms, oidc.RS256) {
		return nil, ErrInvalid
	}
	var scopes []string
	p.profileScope = c.Issuer != appleIssuer && json.Unmarshal(meta.Scopes, &scopes) == nil && slices.Contains(scopes, "profile")
	ep.AuthStyle = style
	p.oauth = oauth2.Config{ClientID: c.ClientID, ClientSecret: c.ClientSecret, RedirectURL: c.RedirectURI, Endpoint: ep, Scopes: []string{"openid", "email"}}
	fields := []string{ep.AuthURL, ep.TokenURL, meta.Keys, c.AuthMethod}
	if p.MicrosoftTenants != nil {
		fields = append(fields, p.MicrosoftTenants...)
	}
	p.binding = sha256.Sum256([]byte(strings.Join(fields, "\x00")))
	cfg := &oidc.Config{ClientID: c.ClientID, Now: clock.Now, SupportedSigningAlgs: []string{oidc.RS256}}
	p.verifier = d.VerifierContext(ctx, cfg)
	if p.tenant != "" {
		// Alias discovery names a template. Check the signed issuer against tid and policy below.
		cfg.SkipIssuerCheck = p.alias()
		p.verifier = oidc.NewVerifier(c.Issuer, tenantKeys{meta.Keys}, cfg)
	}
	return p, nil
}

// Only keys scoped to this tenant or the Microsoft tenant template qualify.
type tenantKeys struct{ endpoint string }

func (k tenantKeys) VerifySignature(ctx context.Context, raw string) ([]byte, error) {
	signed, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil || len(signed.Signatures) != 1 || signed.Signatures[0].Header.KeyID == "" {
		return nil, ErrUnauthorized
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.endpoint, nil)
	if err != nil {
		return nil, ErrUnauthorized
	}
	client := ctx.Value(oauth2.HTTPClient).(*http.Client)
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrUnauthorized
	}
	defer func() { _ = res.Body.Close() }()
	var doc struct{ Keys []json.RawMessage }
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil {
		return nil, ErrUnauthorized
	}

	for _, data := range doc.Keys {
		var scope struct {
			Issuer string `json:"issuer"`
		}
		var key jose.JSONWebKey
		if jsonv2.Unmarshal(data, &scope) == nil && json.Unmarshal(data, &key) == nil && key.KeyID == signed.Signatures[0].Header.KeyID && key.IsPublic() && (key.Use == "" || key.Use == "sig") && (key.Algorithm == "" || key.Algorithm == "RS256") {
			payload, err := signed.Verify(key.Key)
			var claims struct {
				Issuer string `json:"iss"`
				Tenant string `json:"tid"`
			}
			if err == nil && jsonv2.Unmarshal(payload, &claims) == nil && claims.Issuer == tenantIssuer(claims.Tenant) && (scope.Issuer == tenantTemplate || scope.Issuer == claims.Issuer) {
				return payload, nil
			}
		}
	}
	return nil, ErrUnauthorized
}

// OIDCStart carries the redirect and the private browser cookie value.
type OIDCStart struct {
	URL     string
	Browser string `json:"-"`
}

func (OIDCStart) GoString() string { return "[OIDC start]" }
func (OIDCStart) String() string   { return "[OIDC start]" }

// StartOIDC starts a login without choosing an account.
func (s *Service) StartOIDC(ctx context.Context, id string) (OIDCStart, error) {
	start, _, err := s.startOIDC(ctx, id, "", nil, "login", "", CredentialProof{}, nil)
	return start, err
}

// StartOIDCLink binds the attempt to the current session.
func (s *Service) StartOIDCLink(ctx context.Context, id, token, csrf string, proof CredentialProof) (OIDCStart, error) {
	start, _, err := s.startOIDC(ctx, id, token, &csrf, "link", LinkOIDC, proof, nil)
	return start, err
}

// StartDeletionOIDC requests fresh authentication from a linked provider.
func (s *Service) StartDeletionOIDC(ctx context.Context, id, token, csrf string) (OIDCStart, error) {
	start, _, err := s.startOIDC(ctx, id, token, &csrf, "deletion", "", CredentialProof{}, nil)
	return start, err
}

// StartOIDCInvited starts a browser-bound login for an explicit invitation.
func (s *Service) StartOIDCInvited(ctx context.Context, id string, v InvitedSignup) (OIDCStart, error) {
	start, _, err := s.startProvider(ctx, id, "", nil, "login", "", CredentialProof{}, nil, &v)
	return start, err
}

// Distinguish invited attempts even if a flow has expired or been removed.
func invitedBinding(binding [32]byte) [32]byte {
	return sha256.Sum256(append([]byte("invitation\x00"), binding[:]...))
}

func (s *Service) matchesBinding(a OIDCAttempt, binding [32]byte) bool {
	return a.Config == binding || s.invitations != nil && a.Kind == "login" && a.Config == invitedBinding(binding)
}

func (s *Service) startOIDC(ctx context.Context, id, token string, csrf *string, kind string, op CredentialOperation, proof CredentialProof, attemptID *uuid.UUID) (OIDCStart, time.Time, error) {
	return s.startProvider(ctx, id, token, csrf, kind, op, proof, attemptID, nil)
}

func (s *Service) startProvider(ctx context.Context, id, token string, csrf *string, kind string, op CredentialOperation, proof CredentialProof, attemptID *uuid.UUID, input *InvitedSignup) (OIDCStart, time.Time, error) {
	if attemptID != nil && (s.oidc == nil || s.oidc.returns == nil) {
		return OIDCStart{}, time.Time{}, ErrInvalid
	}
	if kind == "deletion" && s.deletion == nil {
		return OIDCStart{}, time.Time{}, ErrForbidden
	}
	if kind == "credential" && !op.valid() {
		return OIDCStart{}, time.Time{}, ErrInvalid
	}
	if s.oidc == nil || s.oidc.providers[id] == nil {
		return OIDCStart{}, time.Time{}, ErrInvalid
	}
	if !s.cfg.Allow(ctx, "oidc") {
		return OIDCStart{}, time.Time{}, ErrLimited
	}
	p := s.oidc.providers[id]
	now := s.cfg.Clock.Now().UTC()
	if !p.usable(now) {
		return OIDCStart{}, time.Time{}, ErrUnauthorized
	}
	a := OIDCAttempt{Kind: kind, Provider: id, Issuer: p.Issuer, ClientID: p.ClientID, RedirectURI: p.RedirectURI, Config: p.binding, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	var c Credential
	var h [32]byte
	if csrf != nil {
		var err error
		c, h, err = s.authorize(ctx, token, csrf)
		if err != nil {
			return OIDCStart{}, time.Time{}, err
		}

		a.AccountID = c.ID
	}
	state, nonce, browser := session.New(), session.New(), session.New()
	a.State, _ = session.Digest(state)
	a.Nonce, _ = session.Digest(nonce)
	a.Browser, _ = session.Digest(browser)
	opts := []oauth2.AuthCodeOption{oidc.Nonce(nonce)}
	if kind == "deletion" || kind == "credential" {
		opts = append(opts, oauth2.SetAuthURLParam("max_age", "0"), oauth2.SetAuthURLParam("prompt", "login"))
	}
	if p.Issuer == appleIssuer {
		a.Method = "apple"
		opts = append(opts, oauth2.SetAuthURLParam("response_mode", "form_post"))
	} else {
		verifier := oauth2.GenerateVerifier()
		a.Method = "S256"
		a.Verifier = &verifier
		opts = append(opts, oauth2.S256ChallengeOption(verifier))
	}
	auth, err := s.authorization(ctx, c, proof)
	if err != nil {
		return OIDCStart{}, time.Time{}, err
	}
	if attemptID != nil {
		*attemptID, err = uuid.NewV7()
		if err != nil {
			return OIDCStart{}, time.Time{}, err
		}
		if token != "" {
			h = sha256.Sum256([]byte(token))
		}
		a.Config = p.returnBinding(s.oidc.landing)
	}
	save := func(store Store) error {
		if attemptID == nil {
			direct, ok := store.(OIDCStore)
			if !ok {
				return ErrInvalid
			}
			return direct.SaveAttempt(ctx, a, c, h, s.cfg.Clock, op, auth)
		}
		redirect, ok := store.(OIDCReturnStore)
		if !ok {
			return ErrInvalid
		}
		r := OIDCReturn{ID: *attemptID, Attempt: a, Path: s.oidc.landing, SessionHash: h, Phase: "pending"}
		if kind == "credential" {
			r.Operation = op
		}
		return redirect.SaveReturn(ctx, r, c, s.cfg.Clock, op, auth)
	}
	if input != nil {
		if kind != "login" {
			return OIDCStart{}, time.Time{}, ErrInvalid
		}
		ref, e := s.invitationReference(ctx, *input)
		if e != nil {
			return OIDCStart{}, time.Time{}, e
		}
		a.Config = invitedBinding(a.Config)
		err = s.bindLogin(ctx, ref, "oidc", "", a.State, a.ExpiresAt, save)
	} else {
		err = save(s.cfg.Store)
	}
	if err != nil {
		return OIDCStart{}, time.Time{}, factorError(err)
	}
	if attemptID == nil && kind == "login" && s.profiles != nil && p.profileScope {
		opts = append(opts, oauth2.SetAuthURLParam("scope", "openid email profile"))
	}
	return OIDCStart{p.oauth.AuthCodeURL(state, opts...), browser}, a.ExpiresAt, nil
}

// CompleteOIDC consumes a callback, including refusals (empty code).
// Deletion returns a *DeletionChallenge error for the original session.
// A successful link returns an empty grant. Login can return ChallengeRequired.
func (s *Service) CompleteOIDC(ctx context.Context, id, browser, state, code string) (Grant, error) {
	g, _, err := s.completeOIDC(ctx, id, browser, state, code, nil)
	return g, err
}

func (s *Service) completeOIDC(ctx context.Context, id, browser, state, code string, response url.Values) (Grant, bool, error) {
	b, ok := session.Digest(browser)
	h, validState := session.Digest(state)
	if !ok || !validState || s.oidc == nil || s.oidc.providers[id] == nil {
		return Grant{}, false, ErrUnauthorized
	}
	if !s.cfg.Allow(ctx, "oidc") {
		return Grant{}, false, ErrLimited
	}
	var a OIDCAttempt
	var result OIDCReturn
	var err error
	if response != nil && s.oidc.returns != nil {
		result, err = s.oidc.returns.ClaimReturn(ctx, id, h, b, s.cfg.Clock.Now())
		if err != nil && !errors.Is(err, ErrUnauthorized) {
			return Grant{}, false, err
		}
	}
	redirect := result.ID != uuid.Nil
	p := s.oidc.providers[id]
	binding := p.binding
	if redirect {
		a = result.Attempt
		if result.Path != s.oidc.landing {
			return Grant{}, false, ErrUnauthorized
		}
		binding = p.returnBinding(result.Path)
	} else {
		a, err = s.oidc.TakeAttempt(ctx, id, h, b, s.cfg.Clock.Now())
		if err != nil {
			return Grant{}, false, err
		}
	}
	if a.Provider != id || !s.matchesBinding(a, binding) || a.Issuer != p.Issuer || a.ClientID != p.ClientID || a.RedirectURI != p.RedirectURI || !p.usable(s.cfg.Clock.Now()) {
		return Grant{}, !redirect, ErrUnauthorized
	}
	var claims providerResult
	err = ErrUnauthorized
	if code != "" && len(code) <= 4096 {
		claims, err = p.exchange(oidc.ClientContext(ctx, s.oidc.client), a, code, s.cfg.Clock, s.apple != nil)
	}
	if claims.refresh != "" {
		result.AppleToken, err = s.sealApple(p.ClientID, claims.Subject, claims.refresh)
		if err != nil {
			return Grant{}, false, err
		}
	}
	if redirect {
		result.Attempt.Verifier = nil
		result.Phase = "failed"
		if response.Get("error") == "access_denied" {
			result.Phase = "refused"
		}
		if err == nil {
			result.Phase, result.Identity = "ready", claims.Identity
			if (a.Kind == "login" || a.Kind == "link") && validAddress(claims.email) {
				result.Email, result.EmailVerified = claims.email, claims.verified
			}
		}
		return Grant{}, false, s.oidc.returns.FinishReturn(ctx, result, s.cfg.Clock.Now().UTC())
	}
	if err != nil {
		return Grant{}, true, ErrUnauthorized
	}
	g, err := s.applyIdentity(ctx, a, claims, time.Time{}, result.AppleToken)
	return g, true, err
}

func (s *Service) applyIdentity(ctx context.Context, a OIDCAttempt, result providerResult, deadline time.Time, token *AppleToken) (Grant, error) {
	i, email := result.Identity, result.email
	if a.Kind == "link" || a.Kind == "deletion" || a.Kind == "credential" {
		c, err := s.oidc.LinkTarget(ctx, a.AccountID)
		if err != nil {
			return Grant{}, err
		}
		if !s.cfg.Admit(ctx, c.Account) {
			return Grant{}, ErrForbidden
		}
		if a.Kind == "deletion" || a.Kind == "credential" {
			challenge := session.New()
			digest, _ := session.Digest(challenge)
			if a.Kind == "credential" {
				if err = s.identityWork(ctx, c.ID, token, func(bound Store) error {
					store, ok := bound.(OIDCStore)
					if !ok {
						return ErrInvalid
					}
					return store.VerifyCredentialIdentity(ctx, c, s.cfg.Clock, a, i, digest)
				}); err != nil {
					return Grant{}, err
				}
				return Grant{}, &CredentialChallenge{challenge, a.ExpiresAt}
			}
			if s.deletion == nil {
				return Grant{}, ErrForbidden
			}
			if err = s.identityWork(ctx, c.ID, token, func(bound Store) error {
				store, ok := bound.(DeletionStore)
				if !ok {
					return ErrInvalid
				}
				return store.VerifyDeletionIdentity(ctx, c, s.cfg.Clock, a, i, digest)
			}); err != nil {
				return Grant{}, err
			}
			return Grant{}, &DeletionChallenge{challenge, a.ExpiresAt}
		}
		if !validAddress(email) {
			email = ""
		}
		_, reserved, _, err := s.microsoftReservation(ctx, i)
		if err != nil {
			return Grant{}, err
		}
		if reserved != uuid.Nil {
			return Grant{}, ErrUnauthorized
		}
		return Grant{}, s.identityWork(ctx, c.ID, token, func(bound Store) error {
			store, ok := bound.(OIDCStore)
			if !ok {
				return ErrInvalid
			}
			return store.LinkIdentity(ctx, c, a, i, email, s.cfg.Clock)
		})
	}
	if a.Kind != "login" {
		return Grant{}, ErrUnauthorized
	}
	var ref *invitationRef
	p := s.oidc.providers[a.Provider]
	if a.Config == invitedBinding(p.binding) || a.Config == invitedBinding(p.returnBinding(s.oidc.landing)) {
		ref = &invitationRef{kind: "oidc", digest: a.State, trusted: p.TrustEmail && result.verified}
	}
	return s.identityLogin(ctx, result, deadline, ref, nil, token)
}

func (p *provider) exchange(ctx context.Context, a OIDCAttempt, code string, clock Clock, capture bool) (providerResult, error) {
	var opts []oauth2.AuthCodeOption
	if p.Issuer != appleIssuer {
		if a.Method != "S256" || a.Verifier == nil || *a.Verifier == "" {
			return providerResult{}, ErrUnauthorized
		}
		opts = append(opts, oauth2.VerifierOption(*a.Verifier))
	} else if a.Method != "apple" || a.Verifier != nil {
		return providerResult{}, ErrUnauthorized
	}
	// A code is single-use. Never retry an exchange.
	t, err := p.oauth.Exchange(ctx, code, opts...)
	if err != nil {
		return providerResult{}, ErrUnauthorized
	}
	raw, _ := t.Extra("id_token").(string)
	token, err := p.verifier.Verify(ctx, raw)
	if err != nil || !p.accepts(token.Issuer) || !clock.Now().Before(token.Expiry) || strings.TrimSpace(token.Subject) == "" || strings.ContainsRune(token.Subject, 0) || sha256.Sum256([]byte(token.Nonce)) != a.Nonce {
		return providerResult{}, ErrUnauthorized
	}
	var claims struct {
		Party  json.RawMessage `json:"azp"`
		Tenant string          `json:"tid"`
		Email  json.RawMessage `json:"email"`
	}
	if token.Claims(&claims) != nil || p.tenant != "" && tenantIssuer(claims.Tenant) != token.Issuer {
		return providerResult{}, ErrUnauthorized
	}
	if p.tenant != "" {
		// The OIDC decoder can also match differently capitalized field names.
		var rawClaims json.RawMessage
		var exact struct {
			Subject string `json:"sub"`
			Issuer  string `json:"iss"`
		}
		if token.Claims(&rawClaims) != nil || jsonv2.Unmarshal(rawClaims, &exact) != nil || exact.Subject != token.Subject || exact.Issuer != token.Issuer {
			return providerResult{}, ErrUnauthorized
		}
	}
	if a.Kind == "deletion" || a.Kind == "credential" {
		var auth struct {
			Time int64 `json:"auth_time"`
		}
		now := clock.Now()
		if a.CreatedAt.IsZero() || !now.Before(a.ExpiresAt) || token.Claims(&auth) != nil || auth.Time <= 0 || time.Unix(auth.Time, 0).Before(a.CreatedAt) || auth.Time > now.Unix() {
			return providerResult{}, ErrUnauthorized
		}
	}
	var party string
	if (claims.Party != nil || len(token.Audience) > 1) && (json.Unmarshal(claims.Party, &party) != nil || party != p.ClientID) {
		return providerResult{}, ErrUnauthorized
	}
	var email string
	if json.Unmarshal(claims.Email, &email) != nil {
		email = ""
	}
	var name *string
	if a.Kind == "login" {
		name = providerDisplayName(token)
	}
	email = strings.TrimSpace(email)
	var rawClaims json.RawMessage
	verified := token.Claims(&rawClaims) == nil && p.verifiedEmail(rawClaims, email)
	result := providerResult{Identity: Identity{token.Issuer, token.Subject}, email: email, name: name, verified: verified}
	if capture && p.Issuer == appleIssuer && len(t.RefreshToken) <= 4096 {
		result.refresh = t.RefreshToken
	}
	return result, nil
}

func providerDisplayName(token *oidc.IDToken) *string {
	// OIDC claim names are case-sensitive. Struct decoding also matches "Name".
	var claims map[string]json.RawMessage
	if token.Claims(&claims) != nil {
		return nil
	}
	raw := claims["name"]
	var value string
	if !jsontext.Value(raw).IsValid() || json.Unmarshal(raw, &value) != nil {
		return nil
	}
	name, err := ValidateDisplayName(value)
	if err != nil {
		return nil
	}
	return &name
}

func (s *Service) microsoftReservation(ctx context.Context, i Identity) (MicrosoftImportStore, uuid.UUID, uuid.UUID, error) {
	store, ok := s.cfg.Store.(MicrosoftImportStore)
	p := s.oidc.providerFor(i.Issuer)
	if !ok || p == nil || p.tenant == "" {
		return nil, uuid.Nil, uuid.Nil, nil
	}
	id, account, err := store.MicrosoftReservation(ctx, p.ClientID, i.Subject)
	return store, id, account, err
}

// AttachOIDCIdentity links a verified external identity to an active account
// from trusted server code, without a session and without WithOIDC. An empty
// email saves none. Repeat calls for the same account succeed without a change.
//
// The caller must have validated an ID token from a provider it trusts for the
// organization. The provider must have verified the address, the organization
// must have proven that it owns the domain, and the account must already belong
// to the organization. A matching address alone is never enough.
//
// It returns ErrUnauthorized for a missing or deleted account and ErrConflict
// when another account holds the identity or a Microsoft import reserves it.
func (s *Service) AttachOIDCIdentity(ctx context.Context, accountID uuid.UUID, i Identity, email string) error {
	store, ok := s.cfg.Store.(IdentityAttachStore)
	if !ok {
		return ErrForbidden
	}
	email = strings.TrimSpace(email)
	if accountID == uuid.Nil || !s.validIdentity(i, email) {
		return ErrInvalid
	}
	// A pending import converts at the next sign-in, which fails once the
	// identity exists, even for the same account.
	_, reserved, _, err := s.microsoftReservation(ctx, i)
	if err != nil {
		return err
	}
	if reserved != uuid.Nil {
		return ErrConflict
	}
	return store.AttachIdentity(ctx, accountID, i, email, s.cfg.Clock.Now().UTC().Truncate(time.Microsecond))
}

func (s *Service) validIdentity(i Identity, email string) bool {
	return allowedURL(i.Issuer, s.cfg.AllowLoopbackHTTP) && utf8.ValidString(i.Issuer+i.Subject) && strings.TrimSpace(i.Subject) != "" &&
		!strings.ContainsRune(i.Issuer+i.Subject, 0) && (email == "" || validAddress(email))
}

// VerifiedIdentity is an exact issuer and subject verified by trusted server code.
type VerifiedIdentity struct {
	Identity
	// Email is required for a new account. It never selects an existing account.
	Email string
	// AllowSignup authorizes this account even when public signup is restricted.
	AllowSignup bool
}

// SignInVerifiedIdentity starts a session or returns *ChallengeRequired.
// The caller verifies the fresh token, browser binding, provider authority,
// address and domain ownership and limits attempts. No local mailbox proof
// is granted. Use AttachOIDCIdentity for an existing member.
func (s *Service) SignInVerifiedIdentity(ctx context.Context, v VerifiedIdentity) (Grant, error) {
	v.Email = strings.TrimSpace(v.Email)
	if _, ok := s.cfg.Store.(OIDCStore); !ok {
		return Grant{}, ErrForbidden
	}
	if !s.validIdentity(v.Identity, v.Email) {
		return Grant{}, ErrInvalid
	}
	return s.identityLogin(ctx, providerResult{Identity: v.Identity, email: v.Email}, time.Time{}, nil, &v, nil)
}

func (s *Service) identityLogin(ctx context.Context, result providerResult, deadline time.Time, ref *invitationRef, external *VerifiedIdentity, token *AppleToken) (Grant, error) {
	store, ok := s.cfg.Store.(OIDCStore)
	if !ok {
		return Grant{}, ErrForbidden
	}
	i, email, name := result.Identity, result.email, result.name
	_, reserved, account, err := s.microsoftReservation(ctx, i)
	if err != nil {
		return Grant{}, err
	}
	if external != nil {
		if reserved != uuid.Nil {
			return Grant{}, ErrUnauthorized
		}
		// Without a configured client, an import cannot be safely disambiguated.
		if imports, ok := store.(MicrosoftImportStore); ok && s.oidc.providerFor(i.Issuer) == nil && strings.HasPrefix(i.Issuer, microsoftBase) {
			id, _, err := imports.MicrosoftReservation(ctx, "", i.Subject)
			if err != nil {
				return Grant{}, err
			}
			if id != uuid.Nil {
				return Grant{}, ErrUnauthorized
			}
		}
	}
	var c Credential
	if reserved != uuid.Nil {
		c, err = store.LinkTarget(ctx, account)
		if err != nil {
			return Grant{}, err
		}
	} else {
		c, err = store.Owner(ctx, i)
	}
	create := errors.Is(err, ErrUnauthorized)
	if create {
		if (!s.canSignup(ref != nil) && (external == nil || !external.AllowSignup)) || !validAddress(email) {
			return Grant{}, ErrUnauthorized
		}
		id, err := uuid.NewV7()
		if err != nil {
			return Grant{}, err
		}
		c = Credential{Account: Account{id, email}, EmailKey: strings.ToLower(email)}
	} else if err != nil {
		return Grant{}, err
	}
	if external == nil {
		ctx = context.WithValue(ctx, providerProofKey{}, result.verified && c.Email == email)
	}
	if !s.cfg.Admit(ctx, c.Account) {
		return Grant{}, ErrForbidden
	}
	return s.issue(ctx, !create, c, func(ctx context.Context, c Credential, g Session) error {
		save := func(bound Store) error {
			oidc, ok := bound.(OIDCStore)
			if !ok {
				return ErrInvalid
			}
			if create {
				if s.profiles != nil {
					seed, ok := bound.(ProfileIdentityStore)
					if !ok {
						return ErrInvalid
					}
					return seed.CreateIdentityWithProfile(ctx, c, i, email, g, name)
				}
				return oidc.CreateIdentity(ctx, c, i, email, g)
			}
			challenge := session.New()
			var h *[32]byte
			if s.factors != nil {
				digest, _ := session.Digest(challenge)
				h = &digest
			}
			var pending bool
			var err error
			direct := deadline.IsZero()
			if direct {
				deadline = g.CreatedAt.Add(5 * time.Minute)
			}
			if reserved != uuid.Nil {
				imports, ok := bound.(MicrosoftImportStore)
				if !ok {
					return ErrInvalid
				}
				pending, err = imports.LoginMicrosoftImport(ctx, c, reserved, s.oidc.providerFor(i.Issuer).ClientID, i, s.cfg.Clock, h, g, deadline)
			} else if direct {
				pending, err = oidc.LoginIdentity(ctx, c, i, s.cfg.Clock, h, g)
			} else {
				returns, ok := bound.(OIDCReturnStore)
				if !ok {
					return ErrInvalid
				}
				pending, err = returns.LoginReturnIdentity(ctx, c, i, s.cfg.Clock, h, g, deadline)
			}
			if err != nil {
				return err
			}
			if pending {
				return &ChallengeRequired{challenge, deadline}
			}
			return nil
		}
		if ref != nil {
			return s.invitedLogin(ctx, *ref, c, g, create, s.withToken(ctx, c.ID, token, save))
		}
		return s.identityWork(ctx, c.ID, token, save)
	})
}

// StartCredentialOIDC requests fresh authentication from a linked identity.
// CompleteOIDC returns a *CredentialChallenge on successful proof.
func (s *Service) StartCredentialOIDC(ctx context.Context, id, token, csrf string, op CredentialOperation) (OIDCStart, error) {
	start, _, err := s.startOIDC(ctx, id, token, &csrf, "credential", op, CredentialProof{}, nil)
	return start, err
}

// UnlinkOIDC removes one exact identity if another sign-in method remains.
func (s *Service) UnlinkOIDC(ctx context.Context, id, subject, token, csrf string, proof CredentialProof) error {
	return s.UnlinkOIDCIdentity(ctx, id, Identity{Subject: subject}, token, csrf, proof)
}

// UnlinkOIDCIdentity requires a concrete issuer for Microsoft aliases.
func (s *Service) UnlinkOIDCIdentity(ctx context.Context, id string, i Identity, token, csrf string, proof CredentialProof) error {
	subject := i.Subject
	if s.oidc == nil || s.oidc.providers[id] == nil || strings.TrimSpace(subject) == "" || strings.ContainsRune(subject, 0) {
		return ErrInvalid
	}
	p := s.oidc.providers[id]
	if i.Issuer == "" && !p.alias() {
		i.Issuer = p.Issuer
	}
	if !p.accepts(i.Issuer) {
		return ErrInvalid
	}
	c, h, err := s.authorize(ctx, token, &csrf)
	if err != nil {
		return err
	}
	a, err := s.authorization(ctx, c, proof)
	if err != nil {
		return err
	}
	return factorError(s.oidc.UnlinkIdentity(ctx, c, h, s.cfg.Clock, i, s.firstFactors(), a))
}

// WithOIDCReturn enables browser redirects after WithOIDC. Include the
// application's external mount prefix in the root-relative landing path.
func (s *Service) WithOIDCReturn(landing string) (*Service, error) {
	store, ok := s.cfg.Store.(OIDCReturnStore)
	callback := strings.Contains(landing, "/v1/oidc/") && strings.HasSuffix(landing, "/callback")
	if !ok || s.oidc == nil || callback || path.Clean(landing) != landing || !regexp.MustCompile("^/[a-zA-Z0-9._~/-]*$").MatchString(landing) {
		return nil, ErrInvalid
	}
	out, o := *s, *s.oidc
	o.returns, o.landing = store, landing
	out.oidc = &o
	return &out, nil
}

func (p *provider) returnBinding(landing string) [32]byte {
	fields := []string{"return", p.ID, p.Issuer, p.ClientID, p.RedirectURI, landing}
	return sha256.Sum256(append(p.binding[:], strings.Join(fields, "\x00")...))
}

var errStale = errors.New("stale OIDC result")

func staleResult(err error) error {
	if errors.Is(err, ErrUnauthorized) {
		return errStale
	}
	return err
}

func (s *Service) takeResult(ctx context.Context, id uuid.UUID, browser, token, csrf string) (OIDCReturn, error) {
	if !s.cfg.Allow(ctx, "oidc") {
		return OIDCReturn{}, ErrLimited
	}
	b, ok := session.Digest(browser)
	if !ok {
		return OIDCReturn{}, errStale
	}
	o := s.oidc
	r, err := o.returns.FindReturn(ctx, id, b, s.cfg.Clock.Now())
	if err != nil {
		return OIDCReturn{}, staleResult(err)
	}
	a := r.Attempt
	p := o.providers[a.Provider]
	if p == nil || r.Path != o.landing || !s.matchesBinding(a, p.returnBinding(o.landing)) || !p.usable(s.cfg.Clock.Now()) || r.Phase == "ready" && !p.accepts(r.Identity.Issuer) {
		return OIDCReturn{}, errStale
	}
	var h [32]byte
	if token != "" {
		h = sha256.Sum256([]byte(token))
	}
	if h != r.SessionHash {
		return OIDCReturn{}, errStale
	}
	if a.Kind != "login" {
		c, _, err := s.authorize(ctx, token, &csrf)
		if err != nil {
			return OIDCReturn{}, staleResult(err)
		}
		if c.ID != a.AccountID {
			return OIDCReturn{}, errStale
		}
	}
	if r.AppleToken != nil {
		if s.apple == nil || p.Issuer != appleIssuer {
			return OIDCReturn{}, errStale
		}
		r.AppleToken.ClientID = p.ClientID
		r.AppleToken.Subject = r.Identity.Subject
		r.AppleToken.ID = r.ID
	}
	return r, staleResult(o.returns.TakeReturn(ctx, r, s.cfg.Clock.Now()))
}

type providerResult struct {
	refresh string
	Identity
	email    string
	name     *string
	verified bool
}

type providerProofKey struct{}

// ProviderEmailVerified reports whether a built-in provider vouched for
// the address passed to Admit. Both values are false outside provider login.
func ProviderEmailVerified(ctx context.Context) (verified, provider bool) {
	verified, provider = ctx.Value(providerProofKey{}).(bool)
	return verified, provider
}

func (p *provider) verifiedEmail(raw []byte, email string) bool {
	var exact struct {
		Email    string         `json:"email"`
		Verified any            `json:"email_verified"`
		Domain   jsontext.Value `json:"xms_edov"`
	}
	if !validAddress(email) || jsonv2.Unmarshal(raw, &exact) != nil || exact.Email != email {
		return false
	}
	if p.tenant != "" {
		switch string(exact.Domain) {
		case "true", `"true"`, "1", `"1"`:
			return true
		}
		return false
	}
	return exact.Verified == true || (p.Issuer == appleIssuer || p.Issuer == googleIssuer) && exact.Verified == "true"
}
