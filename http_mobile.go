// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

// Only these handlers accept an alternative to browser authorization.
func bearerRoute(r *http.Request) bool {
	switch r.URL.Path {
	case "/v1/sessions/current", "/v1/accounts/current/sign-in-methods":
		return r.Method == "GET"
	case "/v1/accounts/current/profile", "/v1/accounts/current/profile/picture":
		return true
	default:
		return r.Method == "GET" && r.PathValue("picture_version") != "" && strings.HasPrefix(r.URL.Path, "/v1/accounts/") && strings.Contains(r.URL.Path, "/pictures/")
	}
}

type accountAuth func(context.Context) (Credential, [32]byte, error)

func (s *Service) browserAuth(token string, proof *string) accountAuth {
	return func(ctx context.Context) (Credential, [32]byte, error) { return s.authorize(ctx, token, proof) }
}

func (a *adapter) accountAuth(r *http.Request) accountAuth {
	if a.service.mobile != nil && len(r.Header.Values("Authorization")) != 0 {
		return func(context.Context) (Credential, [32]byte, error) {
			m, err := a.service.mobileAccess(r)
			return m.Credential, m.SessionHash, err
		}
	}
	var proof *string
	if r.Method != "GET" {
		proof = new(a.proof(r))
	}
	return a.service.browserAuth(cookie(r, a.token), proof)
}

func (a *adapter) AuthorizeMobile(w http.ResponseWriter, r *http.Request, _ api.AuthorizeMobileParams) {
	var v api.MobileAuthorization
	if !readBody(w, r, &v, "response_type", "client_id", "redirect_uri", "state", "code_challenge_method", "code_challenge") {
		return
	}
	if err := a.service.ValidateMobileAuthorization(v); err != nil {
		failure(w, err)
		return
	}
	token, ok := session.Digest(cookie(r, a.token))
	if !ok {
		failure(w, ErrUnauthorized)
		return
	}
	csrf, ok := session.Digest(a.proof(r))
	if !ok {
		failure(w, ErrForbidden)
		return
	}
	code := session.New()
	hash, _ := session.Digest(code)
	_, err := a.service.mobileRequest(r.Context(), MobileRequest{Operation: MobileAuthorize, Input: token, CSRF: csrf, ClientID: v.ClientId, RedirectURI: v.RedirectUri, Code: hash, Challenge: challenge(v)})
	if err != nil {
		failure(w, err)
		return
	}
	respond(w, 200, api.MobileCallback{CallbackUrl: v.RedirectUri + "?" + url.Values{"code": {code}, "state": {v.State}}.Encode()})
}

func (a *adapter) ExchangeMobileCode(w http.ResponseWriter, r *http.Request) {
	var v api.MobileExchange
	if !readBody(w, r, &v, "client_id", "redirect_uri", "code", "code_verifier") {
		return
	}
	h, ok := session.Digest(v.Code)
	if !ok || len(v.CodeVerifier) < 43 || len(v.CodeVerifier) > 128 || !mobileText.MatchString(v.CodeVerifier) || v.RedirectUri == "" || len(v.RedirectUri) > 1024 || len(v.ClientId) > 128 || !mobileText.MatchString(v.ClientId) {
		failure(w, ErrInvalid)
		return
	}
	if !slices.Contains(a.service.mobile[v.ClientId], v.RedirectUri) {
		problem(w, 400, "invalid_grant")
		return
	}
	a.mobilePair(w, r, MobileRequest{Operation: MobileExchange, Input: h, Challenge: sha256.Sum256([]byte(v.CodeVerifier)), ClientID: v.ClientId, RedirectURI: v.RedirectUri})
}

func (a *adapter) RefreshMobileSession(w http.ResponseWriter, r *http.Request) {
	a.refresh(w, r, MobileRotate)
}

func (a *adapter) RevokeMobileSession(w http.ResponseWriter, r *http.Request) {
	a.refresh(w, r, MobileRevoke)
}

func (a *adapter) refresh(w http.ResponseWriter, r *http.Request, op MobileOperation) {
	var v api.MobileRefresh
	if !readBody(w, r, &v, "client_id", "refresh_token") {
		return
	}
	h, ok := session.Digest(v.RefreshToken)
	if !ok || len(v.ClientId) > 128 || !mobileText.MatchString(v.ClientId) {
		failure(w, ErrInvalid)
		return
	}
	a.mobilePair(w, r, MobileRequest{Operation: op, Input: h, ClientID: v.ClientId})
}

func (a *adapter) mobilePair(w http.ResponseWriter, r *http.Request, m MobileRequest) {
	var pair api.MobilePair
	if m.Operation != MobileRevoke {
		pair.TokenType = "Bearer"
		pair.AccessToken = session.New()
		pair.RefreshToken = session.New()
		m.Access, _ = session.Digest(pair.AccessToken)
		m.Refresh, _ = session.Digest(pair.RefreshToken)
	}
	result, err := a.service.mobileRequest(r.Context(), m)
	if errors.Is(err, ErrUnauthorized) {
		problem(w, 400, "invalid_grant")
		return
	}
	if err != nil {
		failure(w, err)
		return
	}
	if m.Operation == MobileRevoke {
		w.WriteHeader(204)
		return
	}
	pair.AccessExpiresAt = result.AccessExpiresAt
	pair.RefreshExpiresAt = result.ExpiresAt
	respond(w, 200, pair)
}
