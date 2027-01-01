// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

type adapter struct {
	service             *Service
	origin, token, csrf string
	secure              bool
	routes              map[string]map[string]http.HandlerFunc
}

// Handler binds the generated routes to an exact browser origin and two
// distinct cookie names. HTTPS requires __Host- names with nonempty suffixes.
// HTTP is only for localhost, its subdomains, 127.0.0.0/8 and [::1]. It
// omits Secure and rejects __Host-, __Secure- and __Http- names in any case.
// Reserve the hostname for trusted services on every port.
// Mount with http.StripPrefix if needed.
func (s *Service) Handler(origin, sessionName, csrfName string) (http.Handler, error) {
	a, err := s.sessionAdapter(origin, sessionName, csrfName)
	if err != nil {
		return nil, err
	}
	a.routes = make(map[string]map[string]http.HandlerFunc)
	return api.HandlerWithOptions(a, api.StdHTTPServerOptions{BaseRouter: a, ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) { failure(w, ErrInvalid) }}), nil
}

// SetSessionCookies writes a grant using the same cookie rules as Handler.
// Call it only after successful sign-in, including any required second factor.
func (s *Service) SetSessionCookies(w http.ResponseWriter, origin, sessionName, csrfName string, g Grant) error {
	a, err := s.sessionAdapter(origin, sessionName, csrfName)
	if err != nil {
		return err
	}
	if g.Token == "" || g.CSRF == "" {
		return ErrInvalid
	}
	w.Header().Set("Cache-Control", "no-store")
	a.cookies(w, g)
	return nil
}

func (s *Service) sessionAdapter(origin, sessionName, csrfName string) (*adapter, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Hostname() == "" || origin != u.Scheme+"://"+u.Host {
		return nil, ErrInvalid
	}
	validName := hostCookie
	if u.Scheme == "http" {
		if s.mobile != nil || !loopbackAuthority(u, true) {
			return nil, fmt.Errorf("HTTPS is required outside loopback: %w", ErrInvalid)
		}
		validName = localCookie
	} else if u.Scheme != "https" {
		return nil, ErrInvalid
	}
	if sessionName == csrfName || !validName(sessionName) || !validName(csrfName) {
		return nil, ErrInvalid
	}
	if p := s.passkeys; p != nil && (!s.supports(origin) || p.cookie == sessionName || p.cookie == csrfName) {
		return nil, ErrInvalid
	}
	if o := s.oidc; o != nil {
		if o.cookie == sessionName || o.cookie == csrfName {
			return nil, ErrInvalid
		}
		for _, p := range o.providers {
			if !strings.HasPrefix(p.RedirectURI, origin+"/") {
				return nil, ErrInvalid
			}
		}
	}
	return &adapter{service: s, origin: origin, token: sessionName, csrf: csrfName, secure: u.Scheme == "https"}, nil
}

func loopbackAuthority(u *url.URL, allowSubdomains bool) bool {
	host := u.Hostname()
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			return false
		}
		authority += ":" + port
	}
	if authority != u.Host {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip == netip.IPv6Loopback() || ip.Is4() && ip.IsLoopback()
	}
	for _, r := range host {
		if r >= utf8.RuneSelf {
			return false
		}
	}
	host = strings.ToLower(host)
	return validDomain(host) && (host == "localhost" || allowSubdomains && strings.HasSuffix(host, ".localhost"))
}

func localCookie(name string) bool {
	lower := strings.ToLower(name)
	return !strings.HasPrefix(lower, "__host-") && !strings.HasPrefix(lower, "__secure-") &&
		!strings.HasPrefix(lower, "__http-") && (&http.Cookie{Name: name}).Valid() == nil
}

// Keep generated registrations so route errors have the same JSON shape.
func (a *adapter) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	method, path, _ := strings.Cut(pattern, " ")
	if a.service.mobile == nil && strings.HasPrefix(path, "/v1/mobile/") {
		return
	}
	if a.service.invitations == nil && strings.HasPrefix(path, "/v1/invitations") {
		return
	}
	if a.service.profiles == nil && (strings.Contains(path, "/profile") || strings.Contains(path, "/pictures/")) {
		return
	}
	if a.service.deletion == nil && (strings.Contains(path, "/deletion") || strings.HasPrefix(path, "/v1/account-deletions/")) {
		return
	}
	if a.service.keys == nil && strings.Contains(path, "/api-keys") {
		return
	}
	if a.service.oidc == nil && strings.Contains(path, "/oidc/") {
		return
	}
	if a.service.emailKeys == nil && (strings.Contains(path, "/email-passkeys") || strings.Contains(path, "/email-sign-ins/passkeys")) {
		return
	}
	if a.service.passkeys == nil && strings.Contains(path, "/passkeys") {
		return
	}
	if a.routes[path] == nil {
		a.routes[path] = make(map[string]http.HandlerFunc)
	}
	a.routes[path][method] = h
}

func (a *adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	mobile := strings.HasPrefix(r.URL.Path, "/v1/mobile/")
	if mobile {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	if r.URL.Path == "/v1/sessions" && r.Method == "GET" || r.URL.Path == "/v1/sessions/logout-all" || r.URL.Path == "/v1/sessions/logout-others" {
		w.Header().Set("Cache-Control", "private, no-store")
	}
	routes := a.routes[r.URL.Path]
	if rest, ok := strings.CutPrefix(r.URL.Path, "/v1/accounts/"); ok {
		if id, v, ok := strings.Cut(rest, "/pictures/"); ok && id != "" && v != "" && !strings.ContainsAny(id+v, "/") {
			routes = a.routes["/v1/accounts/{account_id}/pictures/{picture_version}"]
			r.SetPathValue("account_id", id)
			r.SetPathValue("picture_version", v)
			if len(r.Header.Values("If-None-Match")) > 1 {
				r.Header.Set("If-None-Match", strings.Join(r.Header.Values("If-None-Match"), ","))
			}
		}
	}
	expectedOrigin := a.origin
	if r.URL.Path == "/v1/oidc/results" {
		w.Header().Set("Referrer-Policy", "no-referrer")
		if a.service.oidc == nil || a.service.oidc.returns == nil {
			routes = nil
		}
	} else if id, ok := strings.CutPrefix(r.URL.Path, "/v1/oidc/"); ok {
		routes = nil
		if id, ok = strings.CutSuffix(id, "/callback"); ok && a.service.oidc != nil {
			if p := a.service.oidc.providers[id]; p != nil {
				r.SetPathValue("provider", id)
				w.Header().Set("Referrer-Policy", "no-referrer")
				method := http.MethodGet
				if p.Issuer == appleIssuer {
					method = http.MethodPost
					expectedOrigin = appleIssuer
				}
				routes = map[string]http.HandlerFunc{method: a.routes["/v1/oidc/{provider}/callback"][method]}
				if r.Method == method {
					if len(r.URL.RawQuery) > 8192 {
						problem(w, 413, "large")
						return
					}
				}
			}
		}
	}
	for _, route := range []struct{ prefix, param string }{
		{"/v1/accounts/current/passkeys/", "credentialId"},
		{"/v1/accounts/current/api-keys/", "id"},
	} {
		if id, ok := strings.CutPrefix(r.URL.Path, route.prefix); ok && id != "" && !strings.Contains(id, "/") {
			routes = a.routes[route.prefix+"{"+route.param+"}"]
			r.SetPathValue(route.param, id)
		}
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/accounts/current/email-passkeys/"); ok && id != "" && !strings.Contains(id, "/") && (routes == nil || r.Method == "DELETE") {
		routes = a.routes["/v1/accounts/current/email-passkeys/{credentialId}"]
		r.SetPathValue("credentialId", id)
	}
	if routes == nil {
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/invitations/"); ok && id != "" && !strings.Contains(id, "/") {
			routes = a.routes["/v1/invitations/{id}"]
			r.SetPathValue("id", id)
		}
	}
	if routes == nil {
		problem(w, 404, "missing")
		return
	}
	h := routes[r.Method]
	if h == nil {
		var methods []string
		for method := range routes {
			methods = append(methods, method)
		}
		sort.Strings(methods)
		w.Header().Set("Allow", strings.Join(methods, ", "))
		problem(w, 405, "method")
		return
	}
	native := mobile && r.URL.Path != "/v1/mobile/authorizations"
	if a.service.mobile != nil && len(r.Header.Values("Authorization")) > 0 {
		if !bearerRoute(r) {
			failure(w, ErrUnauthorized)
			return
		}
		native = true
		if r.Method != "GET" {
			// Carry a restriction, never an authorization, across image decoding.
			hash, ok := bearerDigest(r)
			if !ok {
				failure(w, ErrUnauthorized)
				return
			}
			r = r.WithContext(context.WithValue(r.Context(), mobileWriteKey{}, mobileWrite{hash, a.service.cfg.IdleTimeout}))
		}
	}
	if native && !nativeHeaders(r) {
		failure(w, ErrForbidden)
		return
	}
	if !native && r.Method != "GET" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != expectedOrigin) {
		failure(w, ErrForbidden)
		return
	}
	if mobile {
		if r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Content-Type")) > 1 {
			failure(w, ErrInvalid)
			return
		}
		if !a.service.cfg.Allow(r.Context(), "mobile") {
			failure(w, ErrLimited)
			return
		}
	}
	h(w, r)
}

func problem(w http.ResponseWriter, status int, code api.ProblemCode) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Problem{Status: status, Code: code, Detail: http.StatusText(status)})
}

func failure(w http.ResponseWriter, err error) {
	var refusal InvitationError
	var refused DeletionRefusal
	switch {
	case errors.As(err, &refused):
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(api.Problem{Status: http.StatusConflict, Code: "deletion_refused", Detail: "The app does not allow deleting this account now.", Reason: new(string(refused))})
	case errors.As(err, &refusal):
		status := 410
		switch refusal {
		case ErrInvitationMismatch, ErrInvitationConfirmation:
			status = 403
		case ErrInvitationInvalid:
			status = 400
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(api.Problem{Status: status, Code: api.ProblemCode(refusal.Error()), Detail: invitationDetail(refusal)})
	case errors.Is(err, ErrPictureLarge):
		problem(w, 413, "large")
	case errors.Is(err, ErrPictureMedia):
		problem(w, 415, "media")
	case errors.Is(err, ErrPictureMissing):
		problem(w, 404, "missing")
	case errors.Is(err, ErrInvalid):
		problem(w, 400, "invalid")
	case errors.Is(err, ErrUnauthorized):
		problem(w, 401, "unauthorized")
	case errors.Is(err, ErrFreshAuthenticationRequired):
		problem(w, 403, "fresh_authentication_required")
	case errors.Is(err, ErrForbidden):
		problem(w, 403, "forbidden")
	case errors.Is(err, ErrConflict):
		problem(w, 409, "conflict")
	case errors.Is(err, ErrLimited):
		problem(w, 429, "limited")
	default:
		problem(w, 500, "internal")
	}
}

func readBody(w http.ResponseWriter, r *http.Request, dst any, fields ...string) bool {
	return readJSON(w, r, dst, false, fields...)
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any, optional bool, fields ...string) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		problem(w, 413, "large")
		return false
	}
	if optional && err == nil && len(b) == 0 {
		return true
	}
	media, _, mediaErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaErr != nil || media != "application/json" {
		problem(w, 415, "media")
		return false
	}
	if len(fields) > 0 && !validFields(b, fields) {
		failure(w, ErrInvalid)
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF {
		failure(w, ErrInvalid)
		return false
	}
	return true
}

func setCookie(w http.ResponseWriter, c http.Cookie, now, deadline time.Time) {
	c.Expires = deadline.UTC()
	c.MaxAge = int(deadline.Sub(now) / time.Second)
	if c.Value == "" || c.MaxAge < 1 {
		c.Value = ""
		c.MaxAge = -1
		c.Expires = time.Unix(1, 0).UTC()
	}
	http.SetCookie(w, &c)
}

func (a *adapter) cookies(w http.ResponseWriter, g Grant) {
	now := a.service.cfg.Clock.Now()
	for name, value := range map[string]string{a.token: g.Token, a.csrf: g.CSRF} {
		setCookie(w, http.Cookie{Name: name, Value: value, Path: "/", Secure: a.secure, HttpOnly: name == a.token, SameSite: http.SameSiteLaxMode}, now, g.ExpiresAt)
	}
}

func cookie(r *http.Request, name string) string {
	values := r.CookiesNamed(name)
	if len(values) != 1 {
		return ""
	}
	return values[0].Value
}

func (a *adapter) proof(r *http.Request) string {
	v := cookie(r, a.csrf)
	if len(r.Header.Values("X-CSRF-Token")) != 1 || subtle.ConstantTimeCompare([]byte(v), []byte(r.Header.Get("X-CSRF-Token"))) != 1 {
		return ""
	}
	return v
}

func accountJSON(w http.ResponseWriter, status int, c Account) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Account{Id: c.ID, Email: c.Email})
}

func (a *adapter) start(w http.ResponseWriter, r *http.Request, signup bool) {
	if signup {
		var v api.Registration
		if !readBody(w, r, &v, "email", "password", "invited_signup") {
			return
		}
		g, err := a.service.signup(r.Context(), v.Email, v.Password, invitedInput(v.InvitedSignup))
		a.loginResult(w, g, err, 201)
		return
	}
	var v api.Credentials
	if !readBody(w, r, &v) {
		return
	}
	g, err := a.service.Login(r.Context(), v.Email, v.Password)
	a.loginResult(w, g, err, 200)
}

func (a *adapter) loginResult(w http.ResponseWriter, g Grant, err error, status int) {
	var challenge *ChallengeRequired
	if status == 200 && errors.As(err, &challenge) {
		respond(w, 202, api.Challenge{Challenge: challenge.Challenge, ExpiresAt: challenge.ExpiresAt})
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	a.cookies(w, g)
	accountJSON(w, status, g.Account)
}

func (a *adapter) Signup(w http.ResponseWriter, r *http.Request, _ api.SignupParams) {
	a.start(w, r, true)
}

func (a *adapter) Login(w http.ResponseWriter, r *http.Request, _ api.LoginParams) {
	a.start(w, r, false)
}

func (a *adapter) Current(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.accountAuth(r)(r.Context())
	if err != nil {
		failure(w, err)
		return
	}
	accountJSON(w, 200, c.Account)
}

func (a *adapter) finish(w http.ResponseWriter, err error) {
	if err != nil {
		failure(w, err)
		return
	}
	a.cookies(w, Grant{})
	w.WriteHeader(204)
}

func (a *adapter) Logout(w http.ResponseWriter, r *http.Request, _ api.LogoutParams) {
	a.finish(w, a.service.Logout(r.Context(), cookie(r, a.token), a.proof(r)))
}

func (a *adapter) ChangePassword(w http.ResponseWriter, r *http.Request, _ api.ChangePasswordParams) {
	var v api.Replacement
	if !readBody(w, r, &v, "new_password", "current_password", "challenge", "totp_code", "recovery_code") {
		return
	}
	a.finish(w, a.service.ChangePassword(r.Context(), cookie(r, a.token), a.proof(r), v.NewPassword, credentialInput(v.CurrentPassword, v.Challenge, v.TotpCode, v.RecoveryCode)))
}

// Reject null, duplicate and case-folded proof fields before decoding pointers.
func validFields(body []byte, fields []string) bool {
	d := json.NewDecoder(bytes.NewReader(body))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return false
	}
	allowed := map[string]bool{}
	for _, name := range fields {
		allowed[name] = true
	}
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || !allowed[name] {
			return false
		}
		delete(allowed, name)
		if name == "credential" || name == "invited_signup" || name == "payload" {
			var raw json.RawMessage
			if d.Decode(&raw) != nil || name == "invited_signup" && !validFields(raw, []string{"token", "confirmation"}) {
				return false
			}
			continue
		}
		value, err := d.Token()
		if name == "max_uses" {
			if _, ok := value.(float64); !ok {
				return false
			}
			continue
		}
		if name == "redirect" || name == "expected_email_confirmation_required" {
			if _, ok := value.(bool); err != nil || !ok {
				return false
			}
			continue
		}
		v, ok := value.(string)
		if err != nil || !ok || v == "" {
			return false
		}
	}
	return true
}

func respond(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func proofInput(code, recovery *string) Proof {
	var p Proof
	if code != nil {
		p.TOTPCode = *code
	}
	if recovery != nil {
		p.RecoveryCode = *recovery
	}
	return p
}

func (a *adapter) CompleteLogin(w http.ResponseWriter, r *http.Request, _ api.CompleteLoginParams) {
	var v api.Completion
	if !readBody(w, r, &v, "challenge", "totp_code", "recovery_code") {
		return
	}
	g, err := a.service.CompleteLogin(r.Context(), v.Challenge, proofInput(v.TotpCode, v.RecoveryCode))
	if err != nil {
		failure(w, err)
		return
	}
	a.cookies(w, g)
	accountJSON(w, 200, g.Account)
}

func (a *adapter) BeginTOTP(w http.ResponseWriter, r *http.Request, _ api.BeginTOTPParams) {
	proof, ok := optionalProof(w, r)
	if !ok {
		return
	}

	v, err := a.service.BeginTOTP(r.Context(), cookie(r, a.token), a.proof(r), proof)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 201, api.Provisioning{ProvisioningUri: v.URI, ExpiresAt: v.ExpiresAt})
}

func (a *adapter) ConfirmTOTP(w http.ResponseWriter, r *http.Request, _ api.ConfirmTOTPParams) {
	var v api.Confirmation
	if !readBody(w, r, &v, "totp_code") {
		return
	}
	codes, err := a.service.ConfirmTOTP(r.Context(), cookie(r, a.token), a.proof(r), v.TotpCode)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, api.RecoveryCodes{RecoveryCodes: codes.Codes})
}

func (a *adapter) DisableTOTP(w http.ResponseWriter, r *http.Request, _ api.DisableTOTPParams) {
	proof, ok := optionalProof(w, r)
	if !ok {
		return
	}

	err := a.service.DisableTOTP(r.Context(), cookie(r, a.token), a.proof(r), proof)
	if err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}

func emptyBody(w http.ResponseWriter, r *http.Request) bool {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		problem(w, 413, "large")
		return false
	}
	if err != nil || len(b) != 0 {
		failure(w, ErrInvalid)
		return false
	}
	return true
}

func (a *adapter) ceremonyCookie(w http.ResponseWriter, value string) {
	age := 300
	if value == "" {
		age = -1
	}
	http.SetCookie(w, &http.Cookie{Name: a.service.passkeys.cookie, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}

func (a *adapter) options(w http.ResponseWriter, v PasskeyOptions, err error) {
	if err != nil {
		failure(w, err)
		return
	}
	a.ceremonyCookie(w, v.Browser)
	respond(w, 200, v.Options)
}

func (a *adapter) BeginRegistration(w http.ResponseWriter, r *http.Request, _ api.BeginRegistrationParams) {
	proof, ok := optionalProof(w, r)
	if !ok {
		return
	}

	v, err := a.service.BeginRegistration(r.Context(), cookie(r, a.token), a.proof(r), a.origin, proof)
	a.options(w, v, err)
}

func (a *adapter) BeginPasskeyLogin(w http.ResponseWriter, r *http.Request, _ api.BeginPasskeyLoginParams) {
	if !emptyBody(w, r) {
		return
	}
	v, err := a.service.BeginPasskeyLogin(r.Context(), a.origin)
	a.options(w, v, err)
}

func (a *adapter) discardEmailCeremony(w http.ResponseWriter, r *http.Request, browser string) bool {
	h, ok := session.Digest(browser)
	if !ok || a.service.emailKeys == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancel()
	if err := a.service.emailKeys.DiscardEmailCeremony(ctx, h, a.service.cfg.Clock); err != nil {
		failure(w, err)
		return false
	}
	return true
}

func (a *adapter) rejectEmailFinish(w http.ResponseWriter, r *http.Request, browser string, err error) {
	if a.discardEmailCeremony(w, r, browser) {
		failure(w, err)
	}
}

func (a *adapter) discardCeremony(w http.ResponseWriter, r *http.Request, browser string) bool {
	// A transport error still spends the browser's ceremony.
	if h, ok := session.Digest(browser); ok {
		if _, e := a.service.passkeys.ConsumeCeremony(r.Context(), h); e != nil && !errors.Is(e, ErrUnauthorized) {
			failure(w, e)
			return false
		}
	}
	return true
}

func (a *adapter) credentialBody(w http.ResponseWriter, r *http.Request) (string, []byte, bool) {
	browser := cookie(r, a.service.passkeys.cookie)
	a.ceremonyCookie(w, "")
	media, _, parseErr := mime.ParseMediaType(r.Header.Get("Content-Type"))
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	if err == nil && parseErr == nil && media == "application/json" {
		return browser, b, true
	}
	if !a.discardEmailCeremony(w, r, browser) || !a.discardCeremony(w, r, browser) {
		return "", nil, false
	}
	var large *http.MaxBytesError
	switch {
	case errors.As(err, &large):
		problem(w, 413, "large")
	case err != nil:
		failure(w, ErrInvalid)
	default:
		problem(w, 415, "media")
	}
	return "", nil, false
}

func (a *adapter) FinishRegistration(w http.ResponseWriter, r *http.Request, _ api.FinishRegistrationParams) {
	browser, b, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	key, err := a.service.FinishRegistration(r.Context(), cookie(r, a.token), a.proof(r), a.origin, browser, b)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 201, api.Passkey{Id: key.ID, CreatedAt: key.CreatedAt})
}

func (a *adapter) FinishPasskeyLogin(w http.ResponseWriter, r *http.Request, _ api.FinishPasskeyLoginParams) {
	browser, b, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	g, err := a.service.FinishPasskeyLogin(r.Context(), a.origin, browser, b)
	a.loginResult(w, g, err, 200)
}

func (a *adapter) ListPasskeys(w http.ResponseWriter, r *http.Request, params api.ListPasskeysParams) {
	if !validPage(r) {
		failure(w, ErrInvalid)
		return
	}
	limit, cursor := pageValues(params.Limit, params.Cursor)
	keys, next, err := a.service.ListPasskeys(r.Context(), cookie(r, a.token), limit, cursor)
	if err != nil {
		failure(w, err)
		return
	}
	result := api.Passkeys{NextCursor: next, Items: make([]api.Passkey, 0, len(keys))}
	for _, k := range keys {
		result.Items = append(result.Items, api.Passkey{Id: k.ID, CreatedAt: k.CreatedAt})
	}
	respond(w, 200, result)
}

func (a *adapter) RemovePasskey(w http.ResponseWriter, r *http.Request, id api.CredentialID, _ api.RemovePasskeyParams) {
	proof, ok := optionalProof(w, r)
	if !ok {
		return
	}

	if err := a.service.RemovePasskey(r.Context(), cookie(r, a.token), a.proof(r), id, proof); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *adapter) oidcCookie(w http.ResponseWriter, p *provider, value string, deadline time.Time) {
	c := http.Cookie{Name: a.service.oidc.cookie, Value: value, Secure: true, HttpOnly: true, Path: "/", SameSite: http.SameSiteLaxMode}
	if p.Issuer == appleIssuer {
		c.SameSite = http.SameSiteNoneMode
	}
	setCookie(w, c, a.service.cfg.Clock.Now(), deadline)
}

func (a *adapter) StartOIDC(w http.ResponseWriter, r *http.Request, _ api.StartOIDCParams) {
	a.providerStart(w, r, "login")
}

func (a *adapter) StartOIDCLink(w http.ResponseWriter, r *http.Request, _ api.StartOIDCLinkParams) {
	a.providerStart(w, r, "link")
}

func (a *adapter) providerStart(w http.ResponseWriter, r *http.Request, kind string) {
	var choice api.ProviderLogin
	fields := []string{"redirect", "provider"}
	if kind == "login" {
		fields = append(fields, "invited_signup")
	}
	if kind != "link" && kind != "credential" && !readBody(w, r, &choice, fields...) {
		return
	}
	var op CredentialOperation
	var proof CredentialProof
	var csrf *string
	if kind != "login" {
		v := a.proof(r)
		csrf = &v
	}
	switch kind {
	case "credential":
		var v api.CredentialProvider
		if !readBody(w, r, &v, "redirect", "provider", "operation") {
			return
		}
		choice.Provider, choice.Redirect = v.Provider, v.Redirect
		op = CredentialOperation(v.Operation)
	case "link":
		var v api.LinkInput
		if !readBody(w, r, &v, "redirect", "provider", "current_password", "challenge", "totp_code", "recovery_code") {
			return
		}
		choice.Provider, choice.Redirect = v.Provider, v.Redirect
		op = LinkOIDC
		proof = credentialInput(v.CurrentPassword, v.Challenge, v.TotpCode, v.RecoveryCode)
	}
	var id *uuid.UUID
	if choice.Redirect != nil && *choice.Redirect {
		if !a.uniqueSession(r) {
			failure(w, ErrInvalid)
			return
		}
		id = new(uuid.UUID)
	}
	start, deadline, err := a.service.startProvider(r.Context(), choice.Provider, cookie(r, a.token), csrf, kind, op, proof, id, invitedInput(choice.InvitedSignup))
	if err != nil {
		failure(w, err)
		return
	}
	a.oidcCookie(w, a.service.oidc.providers[choice.Provider], start.Browser, deadline)
	respond(w, 200, api.Authorization{AuthorizationUrl: start.URL, AttemptId: id})
}

func (a *adapter) OIDCCallback(w http.ResponseWriter, r *http.Request, id string, _ api.OIDCCallbackParams) {
	if r.ContentLength != 0 {
		failure(w, ErrInvalid)
		return
	}
	a.callback(w, r, id, r.URL.RawQuery)
}

func (a *adapter) AppleCallback(w http.ResponseWriter, r *http.Request, id string, _ api.AppleCallbackParams) {
	if r.URL.RawQuery != "" {
		failure(w, ErrInvalid)
		return
	}
	typ, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || typ != "application/x-www-form-urlencoded" || len(r.Header.Values("Content-Type")) != 1 {
		problem(w, 415, "media")
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 8192))
	if err != nil {
		problem(w, 413, "large")
		return
	}
	a.callback(w, r, id, string(data))
}

func (a *adapter) callback(w http.ResponseWriter, r *http.Request, id, raw string) {
	v, err := url.ParseQuery(raw)
	invalid := err != nil || len(v.Get("code")) > 4096 || v.Get("state") == "" || v.Has("code") == v.Has("error") || v.Get("code") == "" && v.Get("error") == "" || v.Has("iss") && v.Get("iss") != a.service.oidc.providers[id].Issuer
	for _, values := range v {
		if len(values) != 1 {
			invalid = true
		}
	}
	if invalid {
		failure(w, ErrInvalid)
		return
	}
	g, consumed, err := a.service.completeOIDC(r.Context(), id, cookie(r, a.service.oidc.cookie), v.Get("state"), v.Get("code"), v)
	if !consumed && err == nil {
		w.Header().Set("Location", a.service.oidc.landing)
		w.WriteHeader(http.StatusSeeOther)
		return
	}
	if consumed {
		a.oidcCookie(w, a.service.oidc.providers[id], "", time.Time{})
	}
	var credential *CredentialChallenge
	if errors.As(err, &credential) {
		respond(w, 202, api.Challenge{Challenge: credential.Challenge, ExpiresAt: credential.ExpiresAt})
		return
	}
	var challenge *DeletionChallenge
	if errors.As(err, &challenge) {
		respond(w, 202, api.Challenge{Challenge: challenge.Challenge, ExpiresAt: challenge.ExpiresAt})
		return
	}
	if err == nil && g.Token == "" {
		w.WriteHeader(204)
		return
	}
	a.loginResult(w, g, err, 200)
}

func mailResult(w http.ResponseWriter, status int, err error) {
	if err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(status)
}

func (a *adapter) RequestEmailConfirmation(w http.ResponseWriter, r *http.Request, _ api.RequestEmailConfirmationParams) {
	if emptyBody(w, r) {
		mailResult(w, 202, a.service.RequestEmailConfirmation(r.Context(), cookie(r, a.token), a.proof(r)))
	}
}

func (a *adapter) ConfirmEmail(w http.ResponseWriter, r *http.Request, _ api.ConfirmEmailParams) {
	var v api.ConfirmEmailInput
	if readBody(w, r, &v, "token") {
		mailResult(w, 204, a.service.ConfirmEmail(r.Context(), v.Token))
	}
}

func (a *adapter) RequestPasswordReset(w http.ResponseWriter, r *http.Request, _ api.RequestPasswordResetParams) {
	var v api.RequestPasswordResetInput
	if readBody(w, r, &v, "email") {
		mailResult(w, 202, a.service.RequestPasswordReset(r.Context(), v.Email))
	}
}

func (a *adapter) ResetPassword(w http.ResponseWriter, r *http.Request, _ api.ResetPasswordParams) {
	var v api.ResetPasswordInput
	if readBody(w, r, &v, "token", "newPassword") {
		mailResult(w, 204, a.service.ResetPassword(r.Context(), v.Token, v.NewPassword))
	}
}

func apiKeyMetadata(k APIKey) api.APIKey {
	return api.APIKey{Id: k.ID, Name: k.Name, Scope: k.Scope, CreatedAt: k.CreatedAt, UpdatedAt: k.UpdatedAt, LastUsedAt: k.LastUsedAt, ExpiresAt: k.ExpiresAt}
}

func (a *adapter) CreateAPIKey(w http.ResponseWriter, r *http.Request, _ api.CreateAPIKeyParams) {
	var body api.APIKeyInput
	if !readBody(w, r, &body, "name", "scope", "expires_at", "current_password", "challenge", "totp_code", "recovery_code") {
		return
	}
	g, err := a.service.CreateAPIKey(r.Context(), cookie(r, a.token), a.proof(r), body.Name, body.Scope, body.ExpiresAt, credentialInput(body.CurrentPassword, body.Challenge, body.TotpCode, body.RecoveryCode))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 201, api.APIKeyGrant{Key: apiKeyMetadata(g.Key), Secret: g.Secret()})
}

func (a *adapter) ListAPIKeys(w http.ResponseWriter, r *http.Request, params api.ListAPIKeysParams) {
	if !validPage(r) {
		failure(w, ErrInvalid)
		return
	}
	limit := int32(64)
	if params.Limit != nil {
		limit = *params.Limit
	}
	keys, next, err := a.service.ListAPIKeys(r.Context(), cookie(r, a.token), limit, r.URL.Query().Get("cursor"))
	if err != nil {
		failure(w, err)
		return
	}
	result := api.APIKeys{NextCursor: next, Items: make([]api.APIKey, 0, len(keys))}
	for _, k := range keys {
		result.Items = append(result.Items, apiKeyMetadata(k))
	}
	respond(w, 200, result)
}

func (a *adapter) RevokeAPIKey(w http.ResponseWriter, r *http.Request, id uuid.UUID, _ api.RevokeAPIKeyParams) {
	if !emptyBody(w, r) {
		return
	}
	if r.PathValue("id") != id.String() {
		failure(w, ErrInvalid)
		return
	}
	if err := a.service.RevokeAPIKey(r.Context(), cookie(r, a.token), a.proof(r), id); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}

func pageValues(size *int32, after *string) (int32, string) {
	limit := int32(maxPasskeyPage)
	if size != nil {
		limit = *size
	}
	cursor := ""
	if after != nil {
		cursor = *after
	}
	return limit, cursor
}

func validPage(r *http.Request) bool {
	query, err := url.ParseQuery(r.URL.RawQuery)
	return err == nil && len(query["limit"]) <= 1 && len(query["cursor"]) <= 1 &&
		(!query.Has("limit") || query.Get("limit") != "") && (!query.Has("cursor") || query.Get("cursor") != "")
}

func (a *adapter) DeleteAccount(w http.ResponseWriter, r *http.Request, _ api.DeleteAccountParams) {
	var body api.DeletionProof
	if !readBody(w, r, &body, "current_password", "challenge", "totp_code", "recovery_code", "expected_email_confirmation_required") {
		return
	}
	proof := DeletionProof{Factor: proofInput(body.TotpCode, body.RecoveryCode)}
	if body.CurrentPassword != nil {
		proof.Password = *body.CurrentPassword
	}
	if body.Challenge != nil {
		proof.Challenge = string(*body.Challenge)
	}
	outcome, err := a.service.deleteAccount(r.Context(), cookie(r, a.token), a.proof(r), proof, body.ExpectedEmailConfirmationRequired)
	if err != nil {
		failure(w, err)
		return
	}
	if outcome == DeletionAccepted {
		a.cookies(w, Grant{})
	}
	respond(w, 202, api.DeletionResult{Status: outcome})
}

func (a *adapter) GetDeletion(w http.ResponseWriter, r *http.Request) {
	status, err := a.service.AccountDeletion(r.Context(), cookie(r, a.token))
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, status)
}

func (a *adapter) WithdrawDeletion(w http.ResponseWriter, r *http.Request, _ api.WithdrawDeletionParams) {
	mailResult(w, 204, a.service.WithdrawAccountDeletion(r.Context(), cookie(r, a.token), a.proof(r)))
}

func (a *adapter) PreviewDeletion(w http.ResponseWriter, r *http.Request, _ api.PreviewDeletionParams) {
	var v api.ConfirmEmailInput
	if !readBody(w, r, &v, "token") {
		return
	}
	preview, err := a.service.PreviewAccountDeletion(r.Context(), v.Token)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, preview)
}

// ConfirmDeletion leaves cookies alone. They can belong to another account.
func (a *adapter) ConfirmDeletion(w http.ResponseWriter, r *http.Request, _ api.ConfirmDeletionParams) {
	var v api.ConfirmEmailInput
	if !readBody(w, r, &v, "token") {
		return
	}
	if err := a.service.ConfirmAccountDeletion(r.Context(), v.Token); err != nil {
		failure(w, err)
		return
	}
	respond(w, 202, api.DeletionResult{Status: DeletionAccepted})
}

func (a *adapter) BeginDeletionPasskey(w http.ResponseWriter, r *http.Request, _ api.BeginDeletionPasskeyParams) {
	if !emptyBody(w, r) {
		return
	}
	options, err := a.service.BeginDeletionPasskey(r.Context(), cookie(r, a.token), a.proof(r), a.origin)
	a.options(w, options, err)
}

func (a *adapter) FinishDeletionPasskey(w http.ResponseWriter, r *http.Request, _ api.FinishDeletionPasskeyParams) {
	browser, body, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	challenge, err := a.service.FinishDeletionPasskey(r.Context(), cookie(r, a.token), a.proof(r), a.origin, browser, body)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 202, api.Challenge{Challenge: challenge.Challenge, ExpiresAt: challenge.ExpiresAt})
}

func (a *adapter) StartDeletionOIDC(w http.ResponseWriter, r *http.Request, _ api.StartDeletionOIDCParams) {
	a.providerStart(w, r, "deletion")
}

func (a *adapter) BeginCredentialPasskey(w http.ResponseWriter, r *http.Request, _ api.BeginCredentialPasskeyParams) {
	var v api.CredentialIntent
	if !readBody(w, r, &v, "operation") {
		return
	}
	options, err := a.service.BeginCredentialPasskey(r.Context(), cookie(r, a.token), a.proof(r), a.origin, CredentialOperation(v.Operation))
	a.options(w, options, err)
}

func (a *adapter) FinishCredentialPasskey(w http.ResponseWriter, r *http.Request, _ api.FinishCredentialPasskeyParams) {
	browser, body, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	challenge, err := a.service.FinishCredentialPasskey(r.Context(), cookie(r, a.token), a.proof(r), a.origin, browser, body)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 202, api.Challenge{Challenge: challenge.Challenge, ExpiresAt: challenge.ExpiresAt})
}

func (a *adapter) StartCredentialOIDC(w http.ResponseWriter, r *http.Request, _ api.StartCredentialOIDCParams) {
	a.providerStart(w, r, "credential")
}

func credentialInput(password, challenge, code, recovery *string) CredentialProof {
	p := CredentialProof{Factor: proofInput(code, recovery)}
	if password != nil {
		p.Password = *password
	}
	if challenge != nil {
		p.Challenge = *challenge
	}
	return p
}

func optionalProof(w http.ResponseWriter, r *http.Request) (CredentialProof, bool) {
	var v api.CredentialProof
	if !readJSON(w, r, &v, true, "current_password", "challenge", "totp_code", "recovery_code") {
		return CredentialProof{}, false
	}
	return credentialInput(v.CurrentPassword, v.Challenge, v.TotpCode, v.RecoveryCode), true
}

func (a *adapter) UnlinkOIDC(w http.ResponseWriter, r *http.Request, _ api.UnlinkOIDCParams) {
	var v api.UnlinkInput
	if !readBody(w, r, &v, "provider", "issuer", "subject", "current_password", "challenge", "totp_code", "recovery_code") {
		return
	}
	i := Identity{Subject: v.Subject}
	if v.Issuer != nil {
		if *v.Issuer == "" {
			failure(w, ErrInvalid)
			return
		}
		i.Issuer = *v.Issuer
	}
	if err := a.service.UnlinkOIDCIdentity(r.Context(), v.Provider, i, cookie(r, a.token), a.proof(r), credentialInput(v.CurrentPassword, v.Challenge, v.TotpCode, v.RecoveryCode)); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(204)
}

func (a *adapter) RegenerateRecoveryCodes(w http.ResponseWriter, r *http.Request, _ api.RegenerateRecoveryCodesParams) {
	proof, ok := optionalProof(w, r)
	if !ok {
		return
	}
	codes, err := a.service.RegenerateRecoveryCodes(r.Context(), cookie(r, a.token), a.proof(r), proof)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, api.RecoveryCodes{RecoveryCodes: codes.Codes})
}

func (a *adapter) SignInMethods(w http.ResponseWriter, _ *http.Request) {
	respond(w, 200, a.service.SignInMethods())
}

func (a *adapter) AccountSignInMethods(w http.ResponseWriter, r *http.Request, params api.AccountSignInMethodsParams) {
	if !validPage(r) {
		failure(w, ErrInvalid)
		return
	}
	limit, cursor := pageValues(params.Limit, params.Cursor)
	if a.service.emailKeys != nil {
		result, err := a.service.extendedMethods(r.Context(), a.accountAuth(r), limit, cursor)
		if err != nil {
			failure(w, err)
			return
		}
		respond(w, 200, result)
		return
	}
	result, err := a.service.accountSignInMethods(r.Context(), a.accountAuth(r), limit, cursor)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, result)
}

func (a *adapter) uniqueSession(r *http.Request) bool {
	values := r.CookiesNamed(a.token)
	return len(values) == 0 || len(values) == 1 && values[0].Value != ""
}

func (a *adapter) TakeOIDCResult(w http.ResponseWriter, r *http.Request, _ api.TakeOIDCResultParams) {
	var body api.TakeOIDCResultJSONBody
	if !readBody(w, r, &body, "attempt_id") {
		return
	}
	if r.URL.RawQuery != "" || body.AttemptId.Version() != 7 || body.AttemptId.Variant() != uuid.RFC4122 {
		failure(w, ErrInvalid)
		return
	}
	if !a.uniqueSession(r) {
		problem(w, 410, "oidc_stale")
		return
	}
	s := a.service
	result, err := s.takeResult(r.Context(), body.AttemptId, cookie(r, s.oidc.cookie), cookie(r, a.token), a.proof(r))
	if errors.Is(err, errStale) {
		problem(w, 410, "oidc_stale")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	switch result.Phase {
	case "refused":
		problem(w, 403, "oidc_refused")
		return
	case "failed":
		problem(w, 502, "oidc_failed")
		return
	case "ready":
	default:
		problem(w, 410, "oidc_stale")
		return
	}
	attempt := result.Attempt
	g, err := s.applyIdentity(r.Context(), attempt, providerResult{Identity: result.Identity, email: result.Email, verified: result.EmailVerified}, attempt.ExpiresAt, result.AppleToken)
	var login *ChallengeRequired
	var credential *CredentialChallenge
	var deletion *DeletionChallenge
	v := api.ReturnChallenge{Kind: api.ReturnChallengeKind(attempt.Kind)}
	switch {
	case errors.As(err, &login):
		v.Challenge, v.ExpiresAt = login.Challenge, login.ExpiresAt
	case errors.As(err, &credential):
		op := api.CredentialOperation(result.Operation)
		v.Challenge, v.ExpiresAt, v.Operation = credential.Challenge, credential.ExpiresAt, &op
	case errors.As(err, &deletion):
		v.Challenge, v.ExpiresAt = deletion.Challenge, deletion.ExpiresAt
	case err == nil && attempt.Kind == "link":
		w.WriteHeader(204)
		return
	default:
		a.loginResult(w, g, err, 200)
		return
	}
	respond(w, 202, v)
}

func (a *adapter) RequestEmailSignIn(w http.ResponseWriter, r *http.Request, _ api.RequestEmailSignInParams) {
	var v api.RequestEmailSignInJSONRequestBody
	if readBody(w, r, &v, "email", "invited_signup") {
		mailResult(w, 202, a.service.requestEmailSignIn(r.Context(), v.Email, invitedInput(v.InvitedSignup)))
	}
}

func (a *adapter) ConfirmEmailSignIn(w http.ResponseWriter, r *http.Request, _ api.ConfirmEmailSignInParams) {
	var v api.ConfirmEmailSignInJSONRequestBody
	if readBody(w, r, &v, "token") {
		g, err := a.service.ConfirmEmailSignIn(r.Context(), v.Token)
		var key *EmailPasskeyRequired
		if errors.As(err, &key) {
			respond(w, 202, api.EmailPasskeyChallenge{Challenge: key.Challenge, ExpiresAt: key.ExpiresAt, NextStep: "email_passkey", TotpRequired: key.TOTPRequired})
			return
		}
		a.loginResult(w, g, err, 200)
	}
}

func (a *adapter) ListSessions(w http.ResponseWriter, r *http.Request, params api.ListSessionsParams) {
	if !validPage(r) {
		failure(w, ErrInvalid)
		return
	}
	limit, cursor := pageValues(params.Limit, params.Cursor)
	page, err := a.service.ListSessions(r.Context(), cookie(r, a.token), limit, cursor)
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, page)
}

func (a *adapter) LogoutOthers(w http.ResponseWriter, r *http.Request, _ api.LogoutOthersParams) {
	if r.ContentLength != 0 {
		failure(w, ErrInvalid)
		return
	}
	if err := a.service.LogoutOthers(r.Context(), cookie(r, a.token), a.proof(r)); err != nil {
		failure(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *adapter) LogoutAll(w http.ResponseWriter, r *http.Request, _ api.LogoutAllParams) {
	if r.ContentLength != 0 {
		failure(w, ErrInvalid)
		return
	}
	a.finish(w, a.service.LogoutAll(r.Context(), cookie(r, a.token), a.proof(r)))
}

func (a *adapter) BeginEmailPasskeySelection(w http.ResponseWriter, r *http.Request, _ api.BeginEmailPasskeySelectionParams) {
	var v api.EmailKeyChoice
	if readBody(w, r, &v, "credential_id") {
		out, err := a.service.BeginEmailPasskeySelection(r.Context(), cookie(r, a.token), a.proof(r), a.origin, v.CredentialId)
		a.options(w, out, err)
	}
}

func (a *adapter) FinishEmailPasskeySelection(w http.ResponseWriter, r *http.Request, _ api.FinishEmailPasskeySelectionParams) {
	browser, b, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	codes, err := a.service.FinishEmailPasskeySelection(r.Context(), cookie(r, a.token), a.proof(r), a.origin, browser, b)
	if err != nil {
		a.rejectEmailFinish(w, r, browser, err)
		return
	}
	var out api.EmailKeyCodes
	if len(codes.Codes) > 0 {
		out.PasskeyCodes = &codes.Codes
	}
	respond(w, 200, out)
}

func (a *adapter) DeselectEmailPasskey(w http.ResponseWriter, r *http.Request, id api.CredentialID, _ api.DeselectEmailPasskeyParams) {
	if emptyBody(w, r) {
		mailResult(w, 204, a.service.DeselectEmailPasskey(r.Context(), cookie(r, a.token), a.proof(r), id))
	}
}

func (a *adapter) DisableEmailPasskeys(w http.ResponseWriter, r *http.Request, _ api.DisableEmailPasskeysParams) {
	if emptyBody(w, r) {
		mailResult(w, 204, a.service.DisableEmailPasskeys(r.Context(), cookie(r, a.token), a.proof(r)))
	}
}

func (a *adapter) BeginEmailPasskeyLogin(w http.ResponseWriter, r *http.Request, _ api.BeginEmailPasskeyLoginParams) {
	var v api.EmailKeyPending
	if readBody(w, r, &v, "challenge") {
		out, err := a.service.BeginEmailPasskeyLogin(r.Context(), v.Challenge, a.origin)
		a.options(w, out, err)
	}
}

func (a *adapter) BeginEmailPasskeyRecovery(w http.ResponseWriter, r *http.Request, _ api.BeginEmailPasskeyRecoveryParams) {
	var v api.EmailKeyRecovery
	if readBody(w, r, &v, "challenge", "passkey_code") {
		out, err := a.service.BeginEmailPasskeyRecovery(r.Context(), v.Challenge, a.origin, v.PasskeyCode)
		a.options(w, out, err)
	}
}

func (a *adapter) FinishEmailPasskeyRecovery(w http.ResponseWriter, r *http.Request, _ api.FinishEmailPasskeyRecoveryParams) {
	browser, b, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	var v api.EmailKeyRegistration
	if !validFields(b, []string{"challenge", "credential"}) || json.Unmarshal(b, &v) != nil {
		a.rejectEmailFinish(w, r, browser, ErrInvalid)
		return
	}
	out, err := a.service.FinishEmailPasskeyRecovery(r.Context(), v.Challenge, a.origin, browser, v.Credential)
	if err != nil {
		a.rejectEmailFinish(w, r, browser, err)
		return
	}
	a.options(w, out, nil)
}

func (a *adapter) FinishEmailPasskeyLogin(w http.ResponseWriter, r *http.Request, _ api.FinishEmailPasskeyLoginParams) {
	browser, b, ok := a.credentialBody(w, r)
	if !ok {
		return
	}
	var v api.EmailKeyAssertion
	if !validFields(b, []string{"challenge", "credential", "totp_code", "recovery_code"}) || json.Unmarshal(b, &v) != nil || v.TotpCode != nil && v.RecoveryCode != nil {
		a.rejectEmailFinish(w, r, browser, ErrInvalid)
		return
	}
	g, codes, err := a.service.FinishEmailPasskeyLogin(r.Context(), v.Challenge, a.origin, browser, v.Credential, proofInput(v.TotpCode, v.RecoveryCode))
	if err != nil {
		a.rejectEmailFinish(w, r, browser, err)
		return
	}
	a.cookies(w, g)
	out := api.EmailKeyGrant{Id: g.Account.ID, Email: g.Account.Email}
	if len(codes.Codes) > 0 {
		out.PasskeyCodes = &codes.Codes
	}
	respond(w, 200, out)
}
