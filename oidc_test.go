// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
	"golang.org/x/oauth2"
)

const (
	appOrigin = "https://example.org"
	tenantID  = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
)

// A map alone would sort "Name" before "name", hiding overwrite bugs.
type trailingNameClaims struct{ jwt.MapClaims }

func (c trailingNameClaims) MarshalJSON() ([]byte, error) {
	data, err := json.Marshal(c.MapClaims)
	if err != nil {
		return nil, err
	}
	return append(data[:len(data)-1], `,"Name":"Other"}`...), nil
}

type testIssuer struct {
	refresh      string
	revokeStatus int
	revokeErr    error
	cancelRevoke context.CancelFunc
	revokeMu     sync.Mutex
	revoked      []string
	trailingName bool
	exchanges    atomic.Int32
	key          *rsa.PrivateKey
	clock        Clock
	config       OIDCProvider
	params       url.Values
	claims       jwt.MapClaims
	keyIssuer    string
	metadata     string
	badSignature bool
}

func (f *testIssuer) RoundTrip(r *http.Request) (*http.Response, error) {
	issuer := f.config.Issuer
	var body any
	switch r.URL.String() {
	case issuer + "/.well-known/openid-configuration":
		body = map[string]any{"issuer": f.metadata, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys", "scopes_supported": []string{"openid", "email", "profile"}, "id_token_signing_alg_values_supported": []string{"RS256"}}
	case issuer + "/keys":
		key := jose.JSONWebKey{Key: &f.key.PublicKey, KeyID: "demo", Use: "sig"}
		data, err := json.Marshal(key)
		if err != nil {
			return nil, err
		}
		var obj map[string]any
		if err = json.Unmarshal(data, &obj); err != nil {
			return nil, err
		}
		obj["issuer"] = f.keyIssuer
		body = map[string]any{"keys": []any{obj}}
	case issuer + "/token":
		f.exchanges.Add(1)
		if r.Method != "POST" || r.ParseForm() != nil || r.Form.Get("code") != "approved" || r.Form.Get("redirect_uri") != f.config.RedirectURI || r.Form.Get("grant_type") != "authorization_code" {
			return nil, ErrInvalid
		}
		client, secret, _ := r.BasicAuth()
		if f.config.AuthMethod == "client_secret_post" {
			client, secret = r.Form.Get("client_id"), r.Form.Get("client_secret")
		}
		if client != f.config.ClientID || secret != f.config.ClientSecret {
			return nil, ErrInvalid
		}
		verifier := r.Form.Get("code_verifier")
		if issuer == appleIssuer {
			if verifier != "" || f.params.Has("code_challenge") || f.params.Get("response_mode") != "form_post" {
				return nil, ErrInvalid
			}
		} else if verifier == "" || f.params.Get("code_challenge_method") != "S256" || oauth2.S256ChallengeFromVerifier(verifier) != f.params.Get("code_challenge") {
			return nil, ErrInvalid
		}
		claims := jwt.MapClaims{"sub": "person", "aud": client, "iss": issuer, "nonce": f.params.Get("nonce"), "exp": f.clock.Now().Add(time.Minute).Unix(), "tid": tenantID}
		for k, v := range f.claims {
			claims[k] = v
		}
		var payload jwt.Claims = claims
		if f.trailingName {
			payload = trailingNameClaims{claims}
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, payload)
		token.Header["kid"] = "demo"
		raw, err := token.SignedString(f.key)
		if err != nil {
			return nil, err
		}
		if f.badSignature {
			raw += "bad"
		}
		response := map[string]string{"access_token": "unused", "id_token": raw}
		if f.refresh != "" {
			response["refresh_token"] = f.refresh
		}
		body = response
	case appleIssuer + "/auth/revoke":
		if issuer != appleIssuer || r.Method != http.MethodPost || r.ParseForm() != nil || len(r.PostForm) != 4 || r.PostForm.Get("client_id") != f.config.ClientID || r.PostForm.Get("client_secret") != f.config.ClientSecret || r.PostForm.Get("token_type_hint") != "refresh_token" || r.PostForm.Get("token") == "" {
			return nil, ErrInvalid
		}
		f.revokeMu.Lock()
		defer f.revokeMu.Unlock()
		f.revoked = append(f.revoked, r.PostForm.Get("token"))
		if f.cancelRevoke != nil {
			f.cancelRevoke()
			return nil, r.Context().Err()
		}
		if f.revokeErr != nil {
			return nil, f.revokeErr
		}
		status := f.revokeStatus
		if status == 0 {
			status = 200
		}
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader("private response"))}, nil
	default:
		return nil, ErrInvalid
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(string(data)))}, nil
}

func testProvider(t *testing.T, s *Service, issuer string) (*Service, *testIssuer) {
	t.Helper()
	return namedProvider(t, s, issuer, "demo")
}

func namedProvider(t *testing.T, s *Service, issuer, id string) (*Service, *testIssuer) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	must(t, err)
	c := OIDCProvider{ID: id, Issuer: issuer, ClientID: "app", ClientSecret: "example", AuthMethod: "client_secret_basic", RedirectURI: appOrigin + "/v1/oidc/" + id + "/callback"}
	if issuer == appleIssuer {
		signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		must(t, err)
		c.AppleKey = &signing.PublicKey
		c.AuthMethod = "client_secret_post"
		now := s.cfg.Clock.Now()
		for _, life := range []time.Duration{180*24*time.Hour + time.Second, 180 * 24 * time.Hour} {
			token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{"sub": c.ClientID, "iss": "team", "aud": appleIssuer, "iat": now.Unix(), "exp": now.Add(life).Unix()})
			c.ClientSecret, err = token.SignedString(signing)
			must(t, err)
			if c.usable(now) != (life == 180*24*time.Hour) || c.usable(now.Add(life)) {
				t.Fatal("Apple validity")
			}
		}
	}
	f := &testIssuer{metadata: issuer, key: key, clock: s.cfg.Clock, config: c, keyIssuer: issuer, claims: jwt.MapClaims{"email": "New@example.org", "email_verified": true}}
	switch issuer {
	case tenantIssuer("common"), tenantIssuer("organizations"):
		f.metadata = tenantTemplate
		f.keyIssuer = tenantTemplate
		f.claims["iss"] = tenantIssuer(tenantID)
	case tenantIssuer("consumers"):
		f.metadata = tenantIssuer(personalTenant)
		f.keyIssuer = f.metadata
		f.claims["iss"] = f.metadata
		f.claims["tid"] = personalTenant
	}
	ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: f})
	service, err := s.WithOIDC(ctx, "__Host-oidc", c)
	must(t, err)
	return service, f
}

func (f *testIssuer) prepare(t *testing.T, raw string) {
	t.Helper()
	f.prepareScope(t, raw, "openid email")
}

func (f *testIssuer) prepareScope(t *testing.T, raw, scope string) {
	t.Helper()
	u, err := url.Parse(raw)
	must(t, err)
	f.params = u.Query()
	if f.params.Get("scope") != scope || f.params.Get("nonce") == "" || f.params.Get("nonce") == f.params.Get("state") || f.params.Get("response_type") != "code" {
		t.Fatal("authorization parameters")
	}
}

func (f *testIssuer) login(t *testing.T, s *Service) (Grant, error) {
	t.Helper()
	start, err := s.StartOIDC(t.Context(), "demo")
	must(t, err)
	scope := "openid email"
	if s.profiles != nil && f.config.Issuer != appleIssuer {
		scope += " profile"
	}
	f.prepareScope(t, start.URL, scope)
	return s.CompleteOIDC(t.Context(), "demo", start.Browser, f.params.Get("state"), "approved")
}

func TestProviders(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	cfg := config(NewPostgres(pool))
	base, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	_, err = base.StartOIDC(ctx, "demo")
	expectError(t, err, ErrInvalid)
	owners := make(map[uuid.UUID]string)
	for _, issuer := range []string{"https://accounts.google.com", "https://id.example.org/realms/demo", appleIssuer, microsoftBase + tenantID + "/v2.0", microsoftBase + "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb/v2.0"} {
		t.Run(issuer, func(t *testing.T) {
			s, f := testProvider(t, base, issuer)
			tenant := s.oidc.providers["demo"].tenant
			if tenant != "" {
				f.claims["tid"] = "wrong"
				_, err := f.login(t, s)
				expectError(t, err, ErrUnauthorized)
				f.claims["tid"] = tenant
				f.keyIssuer = "wrong"
				_, err = f.login(t, s)
				expectError(t, err, ErrUnauthorized)
				f.keyIssuer = microsoftBase + "{tenantid}/v2.0"
			}
			address := strings.ReplaceAll(strings.TrimPrefix(issuer, "https://"), "/", "-") + "@example.org"
			f.claims["email"] = address
			g, err := f.login(t, s)
			must(t, err)
			if other, ok := owners[g.Account.ID]; ok {
				t.Fatalf("same account for issuers %s and %s", other, issuer)
			}
			owners[g.Account.ID] = issuer
			if g.Account.Email != address {
				t.Fatalf("got address %q, want %q", g.Account.Email, address)
			}
			var count int
			must(t, pool.QueryRow(ctx, "SELECT count(*) FROM accounts WHERE id=$1 AND password_hash IS NULL AND email_verified_at IS NULL", g.Account.ID).Scan(&count))
			if count != 1 {
				t.Fatal("unexpected confirmation or password")
			}
			for _, email := range []any{nil, "changed@example.org"} {
				f.claims["email"] = email
				repeat, err := f.login(t, s)
				must(t, err)
				if repeat.Account != g.Account {
					t.Fatal("changed owner")
				}
			}
		})
	}
}

func TestOIDCClaims(t *testing.T) {
	base, err := New(config(NewPostgres(database(t))))
	must(t, err)
	s, f := testProvider(t, base, "https://accounts.google.com")
	for _, name := range []string{"iss", "aud", "nonce", "azp", "sub", "exp", "email", "signature", "party"} {
		t.Run(name, func(t *testing.T) {
			f.claims = jwt.MapClaims{"email": "new@example.org", name: "wrong"}
			f.badSignature = name == "signature"
			switch name {
			case "sub":
				f.claims[name] = ""
			case "exp":
				f.claims[name] = f.clock.Now().Unix()
			case "party":
				f.claims["aud"] = []string{"app", "other"}
			}
			_, err := f.login(t, s)
			expectError(t, err, ErrUnauthorized)
		})
	}
}

func TestIdentityLifecycle(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	allowed, admit := true, true
	cfg.Allow = func(context.Context, string) bool { return allowed }
	cfg.Admit = func(context.Context, Account) bool { return admit }
	base, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	s, f := testProvider(t, base, "https://accounts.google.com")
	s, err = s.WithProfiles(selfOnly)
	must(t, err)
	f.claims["name"] = "Provider"
	g, err := s.Signup(ctx, "new@example.org", factorPassword)
	must(t, err)
	_, err = f.login(t, s)
	expectError(t, err, ErrUnauthorized)
	allowed = false
	_, err = s.StartOIDC(ctx, "demo")
	expectError(t, err, ErrLimited)
	allowed = true
	admit = false
	_, err = f.login(t, s)
	expectError(t, err, ErrForbidden)
	admit = true
	link, err := s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	f.prepare(t, link.URL)
	linked, err := s.CompleteOIDC(ctx, "demo", link.Browser, f.params.Get("state"), "approved")
	must(t, err)
	profile, err := s.Profile(ctx, g.Token)
	must(t, err)
	if profile.DisplayName != nil {
		t.Fatal("link seeded profile")
	}
	if linked.Token != "" {
		t.Fatal("link granted session")
	}
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, cfg.Clock.Now()))
	must(t, err)
	admit = false
	_, err = f.login(t, s)
	expectError(t, err, ErrForbidden)
	admit = true
	pending, err := f.login(t, s)
	var ch *ChallengeRequired
	if !errors.As(err, &ch) || pending.Token != "" {
		t.Fatal("missing challenge", err)
	}
	done, err := s.CompleteLogin(ctx, ch.Challenge, Proof{RecoveryCode: codes.Codes[0]})
	must(t, err)
	if done.Account != g.Account {
		t.Fatal("wrong owner")
	}
}

func TestCredentialProvider(t *testing.T) {
	ctx := t.Context()
	base, _, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	g, err := f.login(t, s)
	must(t, err)
	unlink := func(p CredentialProof) error { return s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, p) }
	expectError(t, unlink(CredentialProof{}), ErrConflict)
	c := s.cfg.Clock.(*clock)
	c.now = c.now.Add(11 * time.Minute)
	expectError(t, unlink(CredentialProof{}), ErrFreshAuthenticationRequired)
	expectError(t, s.ChangePassword(ctx, g.Token, g.CSRF, factorPassword, CredentialProof{}), ErrFreshAuthenticationRequired)
	for _, tc := range []struct {
		sub    string
		offset int64
	}{{"person", -1}, {"person", 1}, {"unknown", 0}, {"person", 0}} {
		start, err := s.StartCredentialOIDC(ctx, "demo", g.Token, g.CSRF, ChangePassword)
		must(t, err)
		f.prepare(t, start.URL)
		f.claims["sub"] = tc.sub
		f.claims["auth_time"] = c.now.Unix() + tc.offset
		_, err = s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
		if tc.sub != "person" || tc.offset != 0 {
			expectError(t, err, ErrUnauthorized)
			continue
		}
		var proof *CredentialChallenge
		if !errors.As(err, &proof) {
			t.Fatal(err)
		}
		must(t, s.ChangePassword(ctx, g.Token, g.CSRF, factorPassword, CredentialProof{Challenge: proof.Challenge}))
	}
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
	g, err = s.Login(ctx, g.Account.Email, factorPassword)
	must(t, err)
	c.now = c.now.Add(11 * time.Minute)
	must(t, unlink(CredentialProof{Password: factorPassword}))
	_, err = s.oidc.Owner(ctx, Identity{f.config.Issuer, "person"})
	expectError(t, err, ErrUnauthorized)
}

func TestUnlinkLastMethodRace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, _, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	g, err := f.login(t, s)
	must(t, err)
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))
	ready := make(chan struct{})
	result := make(chan error, 2)
	go func() { <-ready; result <- s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{}) }()
	go func() { <-ready; result <- s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}) }()
	close(ready)
	a, b := <-result, <-result
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrConflict)
	keys, _, err := s.ListPasskeys(ctx, g.Token, 2, "")
	must(t, err)
	if len(keys) == 0 {
		_, err = f.login(t, s)
	} else {
		_, err = assertion(t, s, key, 13, 1)()
	}
	must(t, err)
}

func TestUnlinkDisabledPasskeys(t *testing.T) {
	t.Parallel()
	base, _, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	g, err := f.login(t, s)
	must(t, err)
	must(t, enrollKey(t, s, g, fixture(g.Account.ID)))
	replica, err := NewWithTOTP(s.cfg, testKeys())
	must(t, err)
	replica, issuer := testProvider(t, replica, f.config.Issuer)
	expectError(t, replica.UnlinkOIDC(t.Context(), "demo", "person", g.Token, g.CSRF, CredentialProof{}), ErrConflict)
	again, err := issuer.login(t, replica)
	must(t, err)
	if again.Account.ID != g.Account.ID {
		t.Fatal("provider signed in to a different account")
	}
}

func TestUnlinkStoredSubject(t *testing.T) {
	t.Parallel()
	base, _, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	subject := strings.Repeat("é", 130)
	f.claims["sub"] = subject
	g, err := f.login(t, s)
	must(t, err)
	must(t, enrollKey(t, s, g, fixture(g.Account.ID)))
	must(t, s.UnlinkOIDC(t.Context(), "demo", subject, g.Token, g.CSRF, CredentialProof{}))
	_, err = s.oidc.Owner(t.Context(), Identity{f.config.Issuer, subject})
	expectError(t, err, ErrUnauthorized)
}

func TestProviderAvailability(t *testing.T) {
	t.Parallel()
	cfg := config(NewPostgres(nil))
	cfg.Admit = func(context.Context, Account) bool { t.Fatal("unexpected admission"); return false }
	cfg.Allow = func(context.Context, string) bool { t.Fatal("unexpected limit check"); return false }
	base, err := New(cfg)
	must(t, err)
	apple, _ := testProvider(t, base, appleIssuer)
	policy := SignInPolicy{DisablePasswordLogin: true}
	s, err := apple.WithSignInPolicy(policy)
	must(t, err)
	if got := s.SignInMethods(); got.Password || !got.Signup || len(got.Providers) != 1 || got.Providers[0].DisplayName != "demo" {
		t.Fatal("provider-only configuration")
	}
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(180 * 24 * time.Hour)
	if len(s.SignInMethods().Providers) != 0 {
		t.Fatal("expired provider")
	}
	_, err = apple.WithSignInPolicy(policy)
	expectError(t, err, ErrInvalid)
	for _, enabled := range []bool{false, true} {
		mail := new(mailbox).config(t.Context())
		mail.PasswordReset = enabled
		configured, err := base.WithMail(mail)
		must(t, err)
		configured.oidc = &oidcService{providers: map[string]*provider{
			"z": {OIDCProvider: OIDCProvider{ID: "z", DisplayName: "A"}},
			"a": {OIDCProvider: OIDCProvider{ID: "a", DisplayName: "Z"}},
		}}
		got := configured.SignInMethods()
		if got.PasswordReset != enabled || len(got.Providers) != 2 || got.Providers[0].Id != "a" || got.Providers[0].DisplayName != "Z" || got.Providers[1].Id != "z" {
			t.Fatal("provider order or reset policy")
		}
	}
}

func TestProviderKind(t *testing.T) {
	t.Parallel()
	base, err := New(config(NewPostgres(nil)))
	must(t, err)
	const realm = "https://id.example.org/realms/demo"
	for _, tc := range []struct{ name, issuer, kind, want string }{
		{"google", googleIssuer, "", "google"},
		{"apple", appleIssuer, "", "apple"},
		{"microsoft common", tenantIssuer("common"), "", "microsoft"},
		{"microsoft organizations", tenantIssuer("organizations"), "", "microsoft"},
		{"microsoft consumers", tenantIssuer("consumers"), "", "microsoft"},
		{"microsoft tenant", tenantIssuer(tenantID), "", "microsoft"},
		{"generic", realm, "", "oidc"},
		{"keycloak", realm, "keycloak", "keycloak"},
		{"generic set to oidc", realm, "oidc", ""},
		{"generic set to Keycloak", realm, "Keycloak", ""},
		{"generic set to google", realm, "google", ""},
		{"google set to keycloak", googleIssuer, "keycloak", ""},
		{"apple set to keycloak", appleIssuer, "keycloak", ""},
		{"microsoft set to keycloak", tenantIssuer("common"), "keycloak", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// testProvider accepts the same config without a kind, so only the kind can fail below.
			plain, f := testProvider(t, base, tc.issuer)
			c := f.config
			c.Kind = tc.kind
			ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: f})
			s, err := base.WithOIDC(ctx, "__Host-oidc", c)
			if tc.want == "" {
				expectError(t, err, ErrInvalid)
				return
			}
			must(t, err)
			raw, err := json.Marshal(s.SignInMethods().Providers)
			must(t, err)
			if want := `[{"display_name":"demo","id":"demo","kind":"` + tc.want + `"}]`; string(raw) != want {
				t.Fatalf("got %s, want %s", raw, want)
			}
			if s.oidc.providers["demo"].binding != plain.oidc.providers["demo"].binding {
				t.Fatal("kind changed the binding")
			}
		})
	}
}

func TestIdentityPages(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	open, f := testProvider(t, base, "https://accounts.google.com")
	s, err := open.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true, DisableSignup: true})
	must(t, err)
	_, err = f.login(t, s)
	expectError(t, err, ErrUnauthorized)
	original, err := f.login(t, open)
	must(t, err)
	f.claims["email"] = "changed@example.org"
	g, err := f.login(t, s)
	must(t, err)
	if g.Account != original.Account {
		t.Fatal("changed owner")
	}
	for _, tc := range []struct{ sub, email string }{{"a", "a@example.org"}, {"b", "invalid"}, {"c", ""}} {
		link, err := s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, CredentialProof{})
		must(t, err)
		f.prepare(t, link.URL)
		f.claims["sub"] = tc.sub
		f.claims["email"] = tc.email
		_, err = s.CompleteOIDC(ctx, "demo", link.Browser, f.params.Get("state"), "approved")
		must(t, err)
	}
	other, err := base.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	cursor := ""
	for _, sub := range []string{"a", "b", "c", "person"} {
		page, err := s.AccountSignInMethods(ctx, g.Token, 1, cursor)
		must(t, err)
		if page.PasswordSet || len(page.Identities.Items) != 1 {
			t.Fatal("unexpected page")
		}
		item := page.Identities.Items[0]
		if item.Provider == nil || item.Provider.Id != "demo" || item.Provider.Kind == nil || *item.Provider.Kind != "google" || item.Subject != sub || !item.Removable || !item.LinkedAt.Equal(f.clock.Now()) {
			t.Fatal("link metadata", sub)
		}
		switch sub {
		case "a", "person":
			want := "a@example.org"
			if sub == "person" {
				want = original.Account.Email
			}
			if item.Email == nil || *item.Email != want {
				t.Fatal("attachment address")
			}
		default:
			if item.Email != nil {
				t.Fatal("invalid address retained")
			}
		}
		cursor = page.Identities.NextCursor
		if (cursor == "") != (sub == "person") {
			t.Fatal("cursor")
		}
		if cursor != "" {
			_, err = s.AccountSignInMethods(ctx, other.Token, 1, cursor)
			expectError(t, err, ErrInvalid)
		}
	}
	retired, err := base.AccountSignInMethods(ctx, g.Token, 64, "")
	must(t, err)
	if len(retired.Identities.Items) != 4 {
		t.Fatal("missing retired identities")
	}
	for _, item := range retired.Identities.Items {
		if item.Provider != nil || item.Removable {
			t.Fatal("retired provider")
		}
	}
	for _, sub := range []string{"a", "b", "c"} {
		must(t, s.UnlinkOIDC(ctx, "demo", sub, g.Token, g.CSRF, CredentialProof{}))
	}
	last, err := s.AccountSignInMethods(ctx, g.Token, 64, "")
	must(t, err)
	if len(last.Identities.Items) != 1 || last.Identities.Items[0].Removable || last.Identities.Items[0].Subject != "person" {
		t.Fatal("last link")
	}
	var count int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM oidc_identity_emails").Scan(&count))
	if count != 1 {
		t.Fatal("retained detached email")
	}
	expectError(t, s.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{}), ErrConflict)
	must(t, s.Logout(ctx, g.Token, g.CSRF))
	_, err = s.AccountSignInMethods(ctx, g.Token, 64, "")
	expectError(t, err, ErrUnauthorized)
}

func TestDisabledPasswordFallback(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, pool, g, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	start, err := s.StartOIDCLink(ctx, "demo", g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	f.prepare(t, start.URL)
	_, err = s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO passkey_credentials VALUES ('bad',$1,'bad',0,'{}',$2,false,false,false,'none',$3,$3)`, g.Account.ID, make([]byte, 16), s.cfg.Clock.Now())
	must(t, err)
	disabled, err := s.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	must(t, err)
	withEmail := verifiedEmailService(t, disabled, g, new(mailbox))
	for _, service := range []*Service{disabled, withEmail} {
		page, err := service.AccountSignInMethods(ctx, g.Token, 64, "")
		must(t, err)
		if !page.PasswordSet || len(page.Identities.Items) != 1 || page.Identities.Items[0].Removable != (service == withEmail) {
			t.Fatal("password fallback")
		}
		err = service.UnlinkOIDC(ctx, "demo", "person", g.Token, g.CSRF, CredentialProof{})
		if service == disabled {
			expectError(t, err, ErrConflict)
		} else {
			must(t, err)
		}
	}
}

type profileIssuerStore struct {
	OIDCStore
	ProfileStore
	attempt OIDCAttempt
	profile Profile
}

func (m *profileIssuerStore) SaveAttempt(_ context.Context, a OIDCAttempt, _ Credential, _ [32]byte, _ Clock, _ CredentialOperation, _ Authorization) error {
	m.attempt = a
	return nil
}

func (m *profileIssuerStore) TakeAttempt(_ context.Context, id string, state, browser [32]byte, _ time.Time) (OIDCAttempt, error) {
	a := m.attempt
	if a.State != state || a.Browser != browser || a.Provider != id {
		return OIDCAttempt{}, ErrUnauthorized
	}
	m.attempt = OIDCAttempt{}
	return a, nil
}

func (m *profileIssuerStore) Owner(context.Context, Identity) (Credential, error) {
	return Credential{}, ErrUnauthorized
}

func (m *profileIssuerStore) CreateIdentityWithProfile(_ context.Context, c Credential, _ Identity, _ string, _ Session, name *string) error {
	m.profile = Profile{Account: c.Account, DisplayName: name}
	return nil
}

func TestProfileClaims(t *testing.T) {
	t.Parallel()
	m := new(profileIssuerStore)
	base, err := New(config(m))
	must(t, err)
	enabled, err := base.WithProfiles(selfOnly)
	must(t, err)
	s, f := testProvider(t, enabled, "https://id.example.org")
	f.claims["picture"] = "https://example.org/unused"
	for _, tc := range []struct {
		name         string
		claim        any
		trailingName bool
		want         string
	}{
		{"missing", nil, false, ""},
		{"wrong case only", nil, true, ""},
		{"wrong case last", "Ada", true, "Ada"},
		{"number", 42, false, ""},
		{"control", "\tAda", false, ""},
		{"valid", "  李  Ada ", false, "李  Ada"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f.trailingName = tc.trailingName
			delete(f.claims, "name")
			if tc.claim != nil {
				f.claims["name"] = tc.claim
			}
			g, err := f.login(t, s)
			must(t, err)
			if m.profile.Account != g.Account || tc.want == "" && m.profile.DisplayName != nil || tc.want != "" && m.profile.Label() != tc.want {
				t.Fatal("unexpected seeded profile")
			}
		})
	}
	s.oidc.providers["demo"].profileScope = false
	start, err := s.StartOIDC(t.Context(), "demo")
	must(t, err)
	f.prepare(t, start.URL)
	apple, af := testProvider(t, enabled, appleIssuer)
	_, err = af.login(t, apple)
	must(t, err)
}

func TestProfileSignup(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	legacy, f := testProvider(t, base, "https://id.example.org")
	f.claims["name"] = "Provider"
	old, err := f.login(t, legacy)
	must(t, err)
	s, err := legacy.WithProfiles(selfOnly)
	must(t, err)
	check := func(id uuid.UUID, want string) {
		t.Helper()
		g, err := f.login(t, s)
		must(t, err)
		p, err := s.Profile(ctx, g.Token)
		must(t, err)
		if p.ID != id || p.Label() != want {
			t.Fatal("profile changed on login")
		}
	}
	check(old.Account.ID, old.Account.Email)
	_, err = pool.Exec(ctx, "INSERT INTO account_profiles(id,account_id,display_name,created_at,updated_at) VALUES ($1,$2,$3,now(),now())", uuid.New(), old.Account.ID, "Imported")
	must(t, err)
	check(old.Account.ID, "Imported")
	f.claims["sub"] = "new"
	f.claims["email"] = "second@example.org"
	_, err = pool.Exec(ctx, "ALTER TABLE sessions ADD CONSTRAINT refuse_profile CHECK(false) NOT VALID")
	must(t, err)
	if _, err = f.login(t, s); err == nil {
		t.Fatal("unexpected signup")
	}
	var intact bool
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM accounts)=1 AND (SELECT count(*) FROM account_profiles)=1 AND (SELECT count(*) FROM oidc_identities)=1").Scan(&intact))
	if !intact {
		t.Fatal("partial signup")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE sessions DROP CONSTRAINT refuse_profile")
	must(t, err)
	g, err := f.login(t, s)
	must(t, err)
	f.claims["name"] = "Changed"
	check(g.Account.ID, "Provider")
	edited := "Edited"
	_, err = s.SetDisplayName(ctx, g.Token, g.CSRF, &edited)
	must(t, err)
	check(g.Account.ID, edited)
	_, err = s.SetDisplayName(ctx, g.Token, g.CSRF, nil)
	must(t, err)
	check(g.Account.ID, g.Account.Email)
}

func TestMicrosoftAuthorities(t *testing.T) {
	t.Parallel()
	base, err := New(config(NewPostgres(database(t))))
	must(t, err)
	for _, alias := range []string{"common", "organizations", "consumers"} {
		t.Run(alias, func(t *testing.T) {
			s, f := testProvider(t, base, tenantIssuer(alias))
			f.claims["sub"] = alias
			f.claims["email"] = alias + "@example.org"
			first, err := f.login(t, s)
			must(t, err)
			ctx := context.WithValue(t.Context(), oauth2.HTTPClient, &http.Client{Transport: f})
			c := f.config
			f.metadata = c.Issuer
			_, err = base.WithOIDC(ctx, "__Host-oidc", c)
			expectError(t, err, ErrInvalid)
			f.metadata = s.oidc.providers["demo"].metadataIssuer()
			f.claims["tid"] = "wrong"
			f.claims["TID"] = tenantID
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			delete(f.claims, "TID")
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			id := personalTenant
			if alias == "consumers" {
				id = tenantID
			}
			f.claims["tid"], f.claims["iss"] = id, tenantIssuer(id)
			f.keyIssuer = tenantIssuer(tenantID)
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			f.keyIssuer = tenantTemplate
			f.claims["email"] = "other-" + alias + "@example.org"
			second, err := f.login(t, s)
			if alias != "common" {
				expectError(t, err, ErrUnauthorized)
				return
			}
			must(t, err)
			if first.Account.ID == second.Account.ID {
				t.Fatal("tenant collision")
			}
			for _, ids := range [][]string{{}, {"bad"}, {uuid.Nil.String()}} {
				c.MicrosoftTenants = ids
				_, err = base.WithOIDC(ctx, "__Host-oidc", c)
				expectError(t, err, ErrInvalid)
			}
			c.MicrosoftTenants = []string{tenantID}
			limited, err := base.WithOIDC(ctx, "__Host-oidc", c)
			must(t, err)
			c.MicrosoftTenants[0] = personalTenant
			_, err = f.login(t, limited)
			expectError(t, err, ErrUnauthorized)
			other := c
			other.ID = "other"
			other.RedirectURI = appOrigin + "/v1/oidc/other/callback"
			_, err = base.WithOIDC(ctx, "__Host-oidc", c, other)
			expectError(t, err, ErrInvalid)
		})
	}
}

func TestMicrosoftPolicyChange(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, _, _, _ := passkeySetup(t)
	open, f := testProvider(t, deleting(t, base), tenantIssuer("common"))
	g, err := f.login(t, open)
	must(t, err)
	const accountURL = "https://example.org/account"
	for _, issuer := range []string{tenantIssuer("common"), tenantIssuer(tenantID)} {
		configured, err := open.WithProviderAccountURLs(map[string]string{issuer: accountURL})
		must(t, err)
		methods, err := configured.AccountSignInMethods(ctx, g.Token, 1, "")
		must(t, err)
		dest := methods.Identities.Items[0].AccountUrl
		if (dest != nil) != (issuer == tenantIssuer(tenantID)) || dest != nil && *dest != accountURL {
			t.Fatal("tenant account destination")
		}
	}
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, open, g, key))
	c := f.config
	c.MicrosoftTenants = []string{personalTenant}
	limited, err := base.WithOIDC(context.WithValue(ctx, oauth2.HTTPClient, &http.Client{Transport: f}), "__Host-oidc", c)
	must(t, err)
	page, err := limited.AccountSignInMethods(ctx, g.Token, 1, "")
	must(t, err)
	if item := page.Identities.Items[0]; item.Provider != nil || item.Removable {
		t.Fatal("excluded tenant available")
	}
	expectError(t, limited.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}), ErrConflict)
	expectError(t, limited.UnlinkOIDCIdentity(ctx, "demo", Identity{tenantIssuer(tenantID), "person"}, g.Token, g.CSRF, CredentialProof{}), ErrInvalid)
	open, err = open.WithOIDCReturn("/resume")
	must(t, err)
	limited, err = limited.WithOIDCReturn("/resume")
	must(t, err)
	var id uuid.UUID
	start, _, err := open.startOIDC(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id)
	must(t, err)
	f.prepare(t, start.URL)
	_, _, err = open.completeOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved", url.Values{})
	must(t, err)
	_, err = limited.takeResult(ctx, id, start.Browser, "", "")
	expectError(t, err, errStale)
	result, err := open.takeResult(ctx, id, start.Browser, "", "")
	must(t, err)
	if result.Identity.Issuer != tenantIssuer(tenantID) {
		t.Fatal("lost verified issuer")
	}
	f.claims["tid"], f.claims["iss"] = personalTenant, tenantIssuer(personalTenant)
	f.claims["auth_time"] = open.cfg.Clock.Now().Unix()
	for _, kind := range []string{"credential", "deletion"} {
		var proof OIDCStart
		if kind == "credential" {
			proof, err = open.StartCredentialOIDC(ctx, "demo", g.Token, g.CSRF, ChangePassword)
		} else {
			proof, err = open.StartDeletionOIDC(ctx, "demo", g.Token, g.CSRF)
		}
		must(t, err)
		f.prepare(t, proof.URL)
		_, err = open.CompleteOIDC(ctx, "demo", proof.Browser, f.params.Get("state"), "approved")
		expectError(t, err, ErrUnauthorized)
	}
	must(t, open.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}))
}

func TestInvitedProviderPruning(t *testing.T) {
	ctx := t.Context()
	base, pool, g := invitationSetup(t)
	s, _ := testProvider(t, base, "https://accounts.google.com")
	s, err := s.WithOIDCReturn("/resume")
	must(t, err)
	start := func(input InvitedSignup) error {
		var id uuid.UUID
		_, _, err := s.startProvider(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id, &input)
		return err
	}
	check := func(want int) {
		t.Helper()
		var attempts, returns, flows int
		must(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM oidc_attempts),
			(SELECT count(*) FROM oidc_returns), (SELECT count(*) FROM invitation_flows)`).Scan(&attempts, &returns, &flows))
		if attempts != want || returns != want || flows != want {
			t.Fatalf("got %d attempts, %d returns and %d flows, want %d each", attempts, returns, flows, want)
		}
	}
	must(t, start(handLink(t, s, g, invitationInput(s))))
	check(1)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(5 * time.Minute)
	expectError(t, start(InvitedSignup{Token: session.New()}), ErrInvitationInvalid)
	check(0)
}

func TestInvitedProvider(t *testing.T) {
	ctx := t.Context()
	base, pool, g := invitationSetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	s, err := s.WithOIDCReturn("/resume")
	must(t, err)
	only, err := s.WithSignInPolicy(SignInPolicy{SignupMode: SignupInvitationOnly})
	must(t, err)
	_, err = f.login(t, only)
	expectError(t, err, ErrUnauthorized)
	email := "new@example.org"
	v := invitationInput(s)
	v.Email = &email
	login := func(input InvitedSignup) (Grant, error) {
		t.Helper()
		start, err := only.StartOIDCInvited(ctx, "demo", input)
		must(t, err)
		if strings.Contains(start.URL, input.Token) {
			t.Fatal("link in redirect")
		}
		f.prepare(t, start.URL)
		return only.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
	}
	_, err = login(handLink(t, s, g, v))
	expectError(t, err, ErrInvitationConfirmation)
	input := handLink(t, s, g, invitationInput(s))
	start, err := only.StartOIDCInvited(ctx, "demo", input)
	must(t, err)
	f.prepare(t, start.URL)
	_, err = pool.Exec(ctx, "DELETE FROM invitation_flows")
	must(t, err)
	_, err = s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
	expectError(t, err, ErrInvitationInvalid)
	member, err := login(input)
	must(t, err)
	var verified bool
	must(t, pool.QueryRow(ctx, "SELECT email_verified_at IS NOT NULL FROM accounts WHERE id=$1", member.Account.ID).Scan(&verified))
	if verified {
		t.Fatal("provider claim verified a mailbox")
	}
	input = handLink(t, s, g, invitationInput(s))
	var id uuid.UUID
	start, _, err = only.startProvider(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id, &input)
	must(t, err)
	f.prepare(t, start.URL)
	_, _, err = only.completeOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved", url.Values{})
	must(t, err)
	_, err = only.takeResult(ctx, id, session.New(), "", "")
	expectError(t, err, errStale)
	result, err := only.takeResult(ctx, id, start.Browser, "", "")
	must(t, err)
	signed, err := only.applyIdentity(ctx, result.Attempt, providerResult{Identity: result.Identity, email: result.Email, verified: result.EmailVerified}, result.Attempt.ExpiresAt, result.AppleToken)
	must(t, err)
	if signed.Account.ID != member.Account.ID {
		t.Fatal("identity changed")
	}
	expectError(t, only.AcceptInvitation(ctx, member.Token, member.CSRF, InvitedSignup{}), ErrInvitationInvalid)
	must(t, only.AcceptInvitation(ctx, signed.Token, signed.CSRF, InvitedSignup{}))
}

func TestAttachIdentityValidation(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := NewPostgres(nil)
	legacy, err := New(config(struct{ Store }{store}))
	must(t, err)
	valid := Identity{Issuer: "https://id.example.org/realms/work", Subject: "person"}
	expectError(t, legacy.AttachOIDCIdentity(ctx, uuid.New(), valid, ""), ErrForbidden)
	s, err := New(config(store))
	must(t, err)
	expectError(t, s.AttachOIDCIdentity(ctx, uuid.Nil, valid, ""), ErrInvalid)
	for _, tc := range []struct{ name, issuer, subject, email string }{
		{"insecure issuer", "http://id.example.org", "person", ""},
		{"empty issuer", "", "person", ""},
		{"empty subject", valid.Issuer, "", ""},
		{"blank subject", valid.Issuer, " ", ""},
		{"NUL subject", valid.Issuer, "a\x00b", ""},
		{"invalid subject", valid.Issuer, "a\xff", ""},
		{"address", valid.Issuer, "person", "bad"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			expectError(t, s.AttachOIDCIdentity(ctx, uuid.New(), Identity{tc.issuer, tc.subject}, tc.email), ErrInvalid)
		})
	}
}

func TestAttachIdentity(t *testing.T) {
	for _, configured := range []bool{false, true} {
		t.Run(fmt.Sprintf("configured=%t", configured), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			pool := database(t)
			base, err := New(config(NewPostgres(pool)))
			must(t, err)
			s := deleting(t, base)
			i := Identity{Issuer: "https://id.example.org/realms/work", Subject: "person"}
			var f *testIssuer
			if configured {
				s, f = testProvider(t, s, i.Issuer)
				f.claims["sub"] = i.Subject
			}
			g, err := s.Signup(ctx, factorEmail, factorPassword)
			must(t, err)
			other, err := s.Signup(ctx, "other@example.org", factorPassword)
			must(t, err)
			must(t, s.AttachOIDCIdentity(ctx, g.Account.ID, i, " Work@example.org "))
			s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(time.Minute)
			must(t, s.AttachOIDCIdentity(ctx, g.Account.ID, i, "changed@example.org"))
			expectError(t, s.AttachOIDCIdentity(ctx, other.Account.ID, i, ""), ErrConflict)
			var kept bool
			must(t, pool.QueryRow(ctx, "SELECT i.account_id=$1 AND i.created_at=$2 AND e.email='Work@example.org' FROM oidc_identities i JOIN oidc_identity_emails e USING(issuer,subject)", g.Account.ID, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)).Scan(&kept))
			if !kept {
				t.Fatal("repeat changed the identity")
			}
			if configured {
				signed, err := f.login(t, s)
				must(t, err)
				if signed.Account != g.Account {
					t.Fatal("wrong owner")
				}
			}
			second := Identity{Issuer: i.Issuer, Subject: "second"}
			must(t, s.AttachOIDCIdentity(ctx, g.Account.ID, second, ""))
			must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
			expectError(t, s.AttachOIDCIdentity(ctx, other.Account.ID, i, ""), ErrConflict)
			expectError(t, s.AttachOIDCIdentity(ctx, g.Account.ID, i, ""), ErrUnauthorized)
			expectError(t, s.AttachOIDCIdentity(ctx, uuid.New(), Identity{i.Issuer, "third"}, ""), ErrUnauthorized)
			must(t, s.RunPendingDeletions(ctx))
			must(t, s.AttachOIDCIdentity(ctx, other.Account.ID, i, ""))
		})
	}
}

func TestAttachReservedIdentity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := base.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	other, err := base.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	s, f := testProvider(t, base, tenantIssuer("common"))
	_, err = pool.Exec(ctx, `INSERT INTO microsoft_identity_imports(id,account_id,client_id,subject,linked_at,created_at,updated_at)
 VALUES ($1,$2,'app','person',$3,$3,$3)`, uuid.Must(uuid.NewV7()), g.Account.ID, s.cfg.Clock.Now())
	must(t, err)
	i := Identity{Issuer: tenantIssuer(tenantID), Subject: "person"}
	for _, service := range []*Service{base, s} {
		_, err = service.SignInVerifiedIdentity(ctx, VerifiedIdentity{Identity: i, Email: "available@example.org"})
		expectError(t, err, ErrUnauthorized)
	}
	for _, id := range []uuid.UUID{other.Account.ID, g.Account.ID} {
		expectError(t, s.AttachOIDCIdentity(ctx, id, i, ""), ErrConflict)
	}
	signed, err := f.login(t, s)
	must(t, err)
	if signed.Account != g.Account {
		t.Fatal("reservation lost")
	}
	must(t, s.AttachOIDCIdentity(ctx, g.Account.ID, i, ""))
	expectError(t, s.AttachOIDCIdentity(ctx, other.Account.ID, i, ""), ErrConflict)
}

func TestAttachIdentityRace(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	a, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	b, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	for n := range 8 {
		i := Identity{Issuer: "https://id.example.org", Subject: fmt.Sprint("person-", n)}
		result := make(chan error, 2)
		for _, id := range []uuid.UUID{a.Account.ID, b.Account.ID} {
			go func() { result <- s.AttachOIDCIdentity(ctx, id, i, "work@example.org") }()
		}
		won, lost := <-result, <-result
		if won != nil {
			won, lost = lost, won
		}
		must(t, won)
		expectError(t, lost, ErrConflict)
	}
	var single bool
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM oidc_identities)=8 AND (SELECT count(*) FROM oidc_identity_emails)=8").Scan(&single))
	if !single {
		t.Fatal("partial attachment")
	}
}

func TestProviderProofClaims(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		issuer, claim string
		want          bool
	}{
		{"generic", `"email_verified":true`, true},
		{"generic", `"email_verified":"true"`, false},
		{"generic", `"email_verified":1`, false},
		{"generic", `"Email_verified":true`, false},
		{"generic", `"email_verified":false,"email_verified":true`, false},
		{"generic", `"email_verified":true,"email":"a@example.org"`, false},
		{"generic", `"other":true`, false},
		{appleIssuer, `"email_verified":"true"`, true},
		{googleIssuer, `"email_verified":"true"`, true},
		{googleIssuer, `"email_verified":"TRUE"`, false},
		{"microsoft", `"email_verified":true`, false},
		{"microsoft", `"xms_edov":true`, true},
		{"microsoft", `"xms_edov":"true"`, true},
		{"microsoft", `"xms_edov":"1"`, true},
		{"microsoft", `"xms_edov":1`, true},
		{"microsoft", `"xms_edov":0.99999999999999999`, false},
		{"microsoft", `"xms_edov":1.00000000000000001`, false},
		{"microsoft", `"xms_edov":{}`, false},
	} {
		t.Run(tc.issuer+"/"+tc.claim, func(t *testing.T) {
			p := provider{OIDCProvider: OIDCProvider{Issuer: tc.issuer}}
			if tc.issuer == "microsoft" {
				p.tenant = "common"
			}
			if p.verifiedEmail([]byte(`{"email":"a@example.org",`+tc.claim+"}"), "a@example.org") != tc.want {
				t.Fatal("unexpected proof")
			}
		})
	}
}

func TestProviderProofAdmission(t *testing.T) {
	ctx := t.Context()
	s, err := New(config(NewPostgres(database(t))))
	must(t, err)
	s, f := testProvider(t, s, googleIssuer)
	want := true
	s.cfg.Admit = func(ctx context.Context, _ Account) bool {
		verified, provider := ProviderEmailVerified(ctx)
		return provider && verified == want
	}
	_, err = f.login(t, s)
	must(t, err)
	f.claims["email"] = "changed@example.org"
	want = false
	_, err = f.login(t, s)
	must(t, err)
	if v, p := ProviderEmailVerified(ctx); v || p {
		t.Fatal("proof escaped sign-in")
	}
}

func TestVerifiedIdentityPolicy(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cfg := config(new(singleReturnStore))
	allow := false
	cfg.Admit = func(ctx context.Context, _ Account) bool {
		_, provider := ProviderEmailVerified(ctx)
		return allow && !provider
	}
	base, err := New(cfg)
	must(t, err)
	s, err := base.WithSignInPolicy(SignInPolicy{SignupMode: SignupClosed})
	must(t, err)
	v := VerifiedIdentity{Identity: Identity{googleIssuer, "person"}, Email: "New@example.org"}
	_, err = s.SignInVerifiedIdentity(ctx, v)
	expectError(t, err, ErrUnauthorized)
	v.AllowSignup = true
	_, err = s.SignInVerifiedIdentity(ctx, v)
	expectError(t, err, ErrForbidden)
	allow = true
	g, err := s.SignInVerifiedIdentity(ctx, v)
	must(t, err)
	if g.Token == "" || g.Account.Email != v.Email {
		t.Fatal("missing session")
	}
	v.Email = "invalid"
	_, err = s.SignInVerifiedIdentity(ctx, v)
	expectError(t, err, ErrInvalid)
	_, err = s.SignInVerifiedIdentity(ctx, VerifiedIdentity{})
	expectError(t, err, ErrInvalid)
}

func TestVerifiedIdentityFactor(t *testing.T) {
	ctx := t.Context()
	base, _, g, _ := passkeySetup(t)
	s, _ := testProvider(t, base, googleIssuer)
	v := VerifiedIdentity{Identity: Identity{googleIssuer, "external"}, Email: g.Account.Email}
	_, err := base.SignInVerifiedIdentity(ctx, v)
	expectError(t, err, ErrUnauthorized)
	must(t, base.AttachOIDCIdentity(ctx, g.Account.ID, v.Identity, v.Email))
	v.Email = ""
	known, err := s.SignInVerifiedIdentity(ctx, v)
	must(t, err)
	if known.Account != g.Account {
		t.Fatal("wrong owner")
	}
	codes := confirmForDeletion(t, s, g)
	challenge := func() string {
		t.Helper()
		grant, err := base.SignInVerifiedIdentity(ctx, v)
		var required *ChallengeRequired
		if !errors.As(err, &required) || grant.Token != "" {
			t.Fatal("expected second factor", err)
		}
		return required.Challenge
	}
	done, err := base.CompleteLogin(ctx, challenge(), Proof{RecoveryCode: codes.Codes[0]})
	must(t, err)
	pending := challenge()
	must(t, s.UnlinkOIDC(ctx, "demo", v.Subject, done.Token, done.CSRF, CredentialProof{}))
	_, err = base.CompleteLogin(ctx, pending, Proof{RecoveryCode: codes.Codes[1]})
	expectError(t, err, ErrUnauthorized)
}

func TestIdentityLoopbackHTTP(t *testing.T) {
	cfg := config(NewPostgres(database(t)))
	base, err := New(cfg)
	must(t, err)
	g, err := base.Signup(t.Context(), factorEmail, factorPassword)
	must(t, err)
	testTrustedURLs(t, func(t *testing.T, enabled bool, raw string, want error) {
		ctx := t.Context()
		cfg.AllowLoopbackHTTP = enabled
		s, err := New(cfg)
		must(t, err)
		v := VerifiedIdentity{Identity: Identity{raw, "member"}, Email: "member@intranet"}
		expectError(t, s.AttachOIDCIdentity(ctx, g.Account.ID, v.Identity, v.Email), ErrInvalid)
		_, err = s.SignInVerifiedIdentity(ctx, v)
		expectError(t, err, ErrInvalid)
		v.Email = g.Account.Email
		expectError(t, s.AttachOIDCIdentity(ctx, g.Account.ID, v.Identity, v.Email), want)
		grant, err := s.SignInVerifiedIdentity(ctx, v)
		expectError(t, err, want)
		if want == nil && grant.Account.ID != g.Account.ID {
			t.Fatal("wrong owner")
		}
	})
	provider := OIDCProvider{ID: "dev", Issuer: "http://localhost:9000", ClientID: "app", ClientSecret: "example", AuthMethod: "client_secret_basic", RedirectURI: appOrigin + "/v1/oidc/dev/callback"}
	s, err := New(cfg)
	must(t, err)
	_, err = s.WithOIDC(t.Context(), "__Host-oidc", provider)
	expectError(t, err, ErrInvalid)
	provider.Issuer, provider.RedirectURI = appOrigin, "http://localhost:9000/v1/oidc/dev/callback"
	_, err = s.WithOIDC(t.Context(), "__Host-oidc", provider)
	expectError(t, err, ErrInvalid)
}

func TestProviderAccountURLs(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := New(config(NewPostgres(database(t))))
	must(t, err)
	const issuer = "https://id.example.org"
	const dest = issuer + "/account"
	for _, bad := range []string{"", "/relative", "http://id.example.org", "https:///missing", "https://user@id.example.org", dest + "?", dest + "#fragment", dest + "?key=value", dest + strings.Repeat("x", 2049)} {
		_, err = s.WithProviderAccountURLs(map[string]string{issuer: bad})
		expectError(t, err, ErrInvalid)
	}
	g, err := s.SignInVerifiedIdentity(ctx, VerifiedIdentity{Identity: Identity{issuer, "person"}, Email: factorEmail})
	must(t, err)
	urls := map[string]string{issuer: dest}
	configured, err := s.WithProviderAccountURLs(urls)
	must(t, err)
	delete(urls, issuer)
	if _, ok := s.ProviderAccountURL(issuer); ok {
		t.Fatal("changed original service")
	}
	if _, ok := configured.ProviderAccountURL(issuer + "/"); ok {
		t.Fatal("nonexact match")
	}
	page, err := configured.AccountSignInMethods(ctx, g.Token, 1, "")
	must(t, err)
	item := page.Identities.Items[0]
	if item.Provider != nil || item.AccountUrl == nil || *item.AccountUrl != dest {
		t.Fatal("external account destination")
	}
}
