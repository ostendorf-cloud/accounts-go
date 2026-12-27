// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ostendorf-cloud/accounts-go/internal/api"
)

func TestHTTP(t *testing.T) {
	pool := database(t)
	cfg := config(NewPostgres(pool))
	admit, allow := true, true
	cfg.Admit = func(context.Context, Account) bool { return admit }
	cfg.Allow = func(context.Context, string) bool { return allow }
	s, err := New(cfg)
	must(t, err)
	const origin = "https://example.org"
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	const signup = "/v1/accounts"
	const login = "/v1/sessions"
	const current = login + "/current"
	const change = signup + "/current/password"
	const body = `{"email":"user@example.org","password":"example password"}`
	const replacement = `{"current_password":"example password","new_password":"changed password"}`
	var cookies []*http.Cookie
	proof := ""
	from := origin
	request := func(method, path, data string, status int, code string) *http.Response {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		if proof != "" {
			r.Header.Set("X-CSRF-Token", proof)
		}
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		resp := w.Result()
		t.Cleanup(func() { _ = resp.Body.Close() })
		if w.Code != status {
			t.Fatalf("%s %s got %d want %d", method, path, w.Code, status)
		}
		if code != "" {
			var p struct{ Code string }
			must(t, json.Unmarshal(w.Body.Bytes(), &p))
			if resp.Header.Get("Content-Type") != "application/problem+json" || p.Code != code {
				t.Fatal("unexpected problem", p.Code)
			}
		} else if status == 204 {
			if len(resp.Cookies()) != 2 || w.Body.Len() != 0 {
				t.Fatal("logout response")
			}
			for _, c := range resp.Cookies() {
				if c.MaxAge >= 0 || c.Value != "" {
					t.Fatal("cookie retained")
				}
			}
		} else {
			var a map[string]any
			must(t, json.Unmarshal(w.Body.Bytes(), &a))
			if len(a) != 2 || a["email"] != "user@example.org" || a["id"] == nil {
				t.Fatal("projection")
			}
		}
		return resp
	}
	start := func(path string, status int) {
		t.Helper()
		cookies = request("POST", path, body, status, "").Cookies()
		if len(cookies) != 2 {
			t.Fatal("cookies missing")
		}
		var token string
		for _, c := range cookies {
			if c.HttpOnly != (c.Name == "__Host-sid") || c.Domain != "" || c.Path != "/" || !c.Secure || c.SameSite != http.SameSiteStrictMode {
				t.Fatal("cookie flags")
			}
			if c.Name == "__Host-proof" {
				proof = c.Value
			} else {
				token = c.Value
			}
		}
		var th, ch []byte
		var safe bool
		want := sha256.Sum256([]byte(token))
		csrf := sha256.Sum256([]byte(proof))
		must(t, pool.QueryRow(t.Context(), `SELECT token_hash,csrf_hash,password_hash LIKE '$argon2id$%' AND email_verified_at IS NULL FROM sessions JOIN accounts ON accounts.id=sessions.account_id WHERE token_hash=$1`, want[:]).Scan(&th, &ch, &safe))
		if !safe || token == proof || !bytes.Equal(th, want[:]) || !bytes.Equal(ch, csrf[:]) {
			t.Fatal("storage")
		}
	}
	request("GET", "/unknown", "", 404, "missing")
	if request("PUT", current, "", 405, "method").Header.Get("Allow") != "DELETE, GET" {
		t.Fatal("allow")
	}
	request("POST", signup, strings.Repeat("x", 4097), 413, "large")
	request("POST", signup, "{}", 400, "invalid")
	from = "https://other.example"
	request("POST", signup, body, 403, "forbidden")
	from = origin
	allow = false
	request("POST", login, `{"email":"user\u0000@example.org","password":"example password"}`, 400, "invalid")
	request("POST", signup, body, 429, "limited")
	for _, path := range []string{signup, login} {
		email := strings.Repeat("é", 121) + "@example.org"
		request("POST", path, strings.Replace(body, "user@example.org", email, 1), 429, "limited")
		request("POST", path, strings.Replace(body, "user@example.org", "a"+email, 1), 400, "invalid")
	}
	withPassword := func(value string) string {
		return strings.Replace(body, "example password", value, 1)
	}
	request("POST", signup, withPassword("123456789"), 400, "invalid")
	request("POST", signup, withPassword("1234567890"), 429, "limited")
	request("POST", login, withPassword(""), 400, "invalid")
	request("POST", login, withPassword("a"), 429, "limited")
	allow = true
	admit = false
	request("POST", signup, body, 403, "forbidden")
	admit = true
	start(signup, 201)
	request("POST", signup, body, 409, "conflict")
	request("GET", current, "", 200, "")
	admit = false
	request("GET", current, "", 403, "forbidden")
	request("POST", login, body, 403, "forbidden")
	admit = true
	saved := proof
	proof = ""
	request("DELETE", current, "", 403, "forbidden")
	proof = saved
	request("DELETE", current, "", 204, "")
	request("GET", current, "", 401, "unauthorized")
	start(login, 200)
	old := cookies
	start(login, 200)
	fresh := cookies
	cookies = old
	request("DELETE", current, "", 403, "forbidden")
	for _, c := range old {
		if c.Name == "__Host-proof" {
			c.Value = proof
		}
	}
	request("DELETE", current, "", 403, "forbidden")
	cookies = fresh
	request("POST", change, strings.Replace(replacement, "example", "invalid", 1), 401, "unauthorized")
	request("POST", change, replacement, 204, "")
	request("GET", current, "", 401, "unauthorized")
	cookies = old
	request("GET", current, "", 401, "unauthorized")
	request("POST", login, body, 401, "unauthorized")
	request("POST", login, strings.Replace(body, "example password", "changed password", 1), 200, "")
	pool.Close()
	request("POST", login, body, 500, "internal")
}

func TestHandlerCookieNames(t *testing.T) {
	s := new(Service)
	for _, names := range [][2]string{
		{"sid", "__Host-proof"},
		{"__Host-sid", "csrf"},
		{"__host-sid", "__Host-proof"},
		{"__Host-sid", "__Host-sid"},
		{"__Host-", "__Host-proof"},
		{"__Host-sid", "__Host-bad name"},
	} {
		if _, err := s.Handler("https://example.org", names[0], names[1]); err != ErrInvalid {
			t.Errorf("Handler with %q returned %v, want ErrInvalid", names, err)
		}
	}
}

func TestFactorHTTP(t *testing.T) {
	cfg := config(NewPostgres(database(t)))
	s, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	const origin = "https://example.org"
	handler, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	const begin = "/v1/accounts/current/totp-enrollments"
	const confirm = begin + "/confirm"
	const disable = "/v1/accounts/current/totp/disable"
	const login = "/v1/sessions"
	const complete = login + "/complete"
	const credentials = `{"email":"reader@example.org","password":"synthetic example"}`
	var cookies []*http.Cookie
	from, csrf := origin, ""
	post := func(path, body string, status int, problem string, dst any) {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		r.Header.Set("X-CSRF-Token", csrf)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		resp := w.Result()
		t.Cleanup(func() { _ = resp.Body.Close() })
		if w.Code != status || resp.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("%s got %d want %d", path, w.Code, status)
		}
		if status < 300 && (path == "/v1/accounts" || path == complete || path == login && status == 200) {
			cookies = resp.Cookies()
			if len(cookies) != 2 {
				t.Fatal("missing cookies")
			}
			for _, c := range cookies {
				if c.Name == "__Host-proof" {
					csrf = c.Value
				}
			}
		} else if len(resp.Cookies()) != 0 {
			t.Fatal("unexpected cookie")
		}
		if problem != "" {
			var p api.Problem
			must(t, json.Unmarshal(w.Body.Bytes(), &p))
			if string(p.Code) != problem || p.Status != status || resp.Header.Get("Content-Type") != "application/problem+json" {
				t.Fatal("wrong problem")
			}
		} else if dst != nil {
			d := json.NewDecoder(w.Body)
			d.DisallowUnknownFields()
			must(t, d.Decode(dst))
		} else if status == 204 && w.Body.Len() != 0 {
			t.Fatal("unexpected body")
		}
	}
	routes := map[string]string{begin: "", confirm: `{"totp_code":"123456"}`, disable: `{"current_password":"example","totp_code":"123456"}`}
	for path, body := range routes {
		post(path, body, 401, "unauthorized", nil)
		from = "https://foreign.example.org"
		post(path, body, 403, "forbidden", nil)
		from = origin
		post(path, strings.Repeat("x", 4097), 413, "large", nil)
	}
	post("/v1/accounts", credentials, 201, "", nil)
	saved := csrf
	csrf = ""
	for path, body := range routes {
		post(path, body, 403, "forbidden", nil)
	}
	csrf = saved
	var setup api.Provisioning
	post(begin, "", 201, "", &setup)
	if !setup.ExpiresAt.Equal(cfg.Clock.Now().Add(10 * time.Minute)) {
		t.Fatal("setup expiry")
	}
	code := authenticator(t, setup.ProvisioningUri, cfg.Clock.Now())
	var codes api.RecoveryCodes
	post(confirm, `{"totp_code":"`+code+`"}`, 200, "", &codes)
	if len(codes.RecoveryCodes) != 10 {
		t.Fatal("recovery count")
	}
	post(begin, "", 409, "conflict", nil)
	cookies = nil
	csrf = ""
	var ch api.Challenge
	post(login, credentials, 202, "", &ch)
	if len(ch.Challenge) != 43 || !ch.ExpiresAt.Equal(cfg.Clock.Now().Add(5*time.Minute)) {
		t.Fatal("challenge")
	}
	prefix := `{"challenge":"` + ch.Challenge + `",`
	for _, bad := range []string{"{", prefix + `"totp_code":null}`, prefix + `"totp_code":"123456","recovery_code":"12345-abcde"}`, prefix + `"totp_code":"123456","totp_code":"123456"}`} {
		post(complete, bad, 400, "invalid", nil)
	}
	post(complete, strings.Repeat("x", 4097), 413, "large", nil)
	body := prefix + `"recovery_code":"` + codes.RecoveryCodes[0] + `"}`
	from = "https://foreign.example.org"
	post(complete, body, 403, "forbidden", nil)
	from = origin
	var account api.Account
	post(complete, body, 200, "", &account)
	if account.Email != factorEmail || csrf == saved {
		t.Fatal("completion")
	}
	post(complete, body, 401, "unauthorized", nil)
	post(login, credentials, 202, "", &ch)
	replay := `{"challenge":"` + ch.Challenge + `","recovery_code":"` + codes.RecoveryCodes[0] + `"}`
	for range 4 {
		post(complete, replay, 401, "unauthorized", nil)
	}
	post(complete, replay, 429, "limited", nil)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(15 * time.Minute)
	post(complete, replay, 401, "unauthorized", nil)
	post(disable, `{"current_password":"synthetic example","recovery_code":"`+codes.RecoveryCodes[1]+`"}`, 204, "", nil)
	post(login, credentials, 200, "", &account)
}
