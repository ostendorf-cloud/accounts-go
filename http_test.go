// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

func checkCookie(t *testing.T, c *http.Cookie, name string, mode http.SameSite, lifetime time.Duration, now time.Time, secure, httpOnly bool) {
	t.Helper()
	age := int(lifetime / time.Second)
	expires := now.Add(lifetime).UTC().Truncate(time.Second)
	if age < 1 {
		age = 0
		expires = time.Unix(1, 0)
	}
	if c.Name != name || c.HttpOnly != httpOnly || c.Secure != secure || c.Path != "/" || c.Domain != "" || c.SameSite != mode || len(c.Unparsed) != 0 || c.Partitioned {
		t.Fatal("wrong cookie scope", name)
	}
	if !c.Expires.Equal(expires) || (c.Value == "") != (age == 0) || !strings.Contains(c.Raw+";", "; Max-Age="+strconv.Itoa(age)+";") {
		t.Fatal("wrong cookie lifetime", name)
	}
}

type cookiePair struct {
	session, csrf string
	secure        bool
}

func (pair cookiePair) check(t *testing.T, cs []*http.Cookie, s *Service, clear bool) {
	t.Helper()
	lifetime := s.cfg.Lifetime
	if clear {
		lifetime = 0
	}
	if len(cs) != 2 || cs[0].Name == cs[1].Name {
		t.Fatal("missing session pair")
	}
	for _, c := range cs {
		if c.Name != pair.session && c.Name != pair.csrf {
			t.Fatal("unexpected cookie")
		}
		checkCookie(t, c, c.Name, http.SameSiteLaxMode, lifetime, s.cfg.Clock.Now(), pair.secure, c.Name == pair.session)
	}
}

func TestCookieRemainder(t *testing.T) {
	for _, d := range []time.Duration{-time.Second, 0, time.Second - 1, time.Second, 1900 * time.Millisecond} {
		t.Run(d.String(), func(t *testing.T) {
			now := time.Date(2030, 1, 1, 12, 0, 0, 500000000, time.FixedZone("local", 3600))
			w := httptest.NewRecorder()
			setCookie(w, http.Cookie{Name: "__Host-sid", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, Value: "value"}, now, now.Add(d))
			checkCookie(t, w.Result().Cookies()[0], "__Host-sid", http.SameSiteLaxMode, d, now, true, true)
		})
	}
}

func TestHTTP(t *testing.T) {
	for _, tc := range []struct {
		origin, apiOrigin, forwarded string
		pair                         cookiePair
	}{
		{"https://example.org", "http://api.example.org", "http", cookiePair{"__Host-sid", "__Host-proof", true}},
		{"http://localhost:3000", "http://localhost:8080", "https", cookiePair{"wishlist_session", "wishlist_csrf", false}},
	} {
		t.Run(tc.origin, func(t *testing.T) {
			testHTTP(t, tc.origin, tc.apiOrigin, tc.forwarded, tc.pair)
		})
	}
}

func testHTTP(t *testing.T, origin, apiOrigin, forwarded string, pair cookiePair) {
	t.Helper()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	cfg.Lifetime += 750 * time.Millisecond
	admit, allow := true, true
	cfg.Admit = func(context.Context, Account) bool { return admit }
	cfg.Allow = func(context.Context, string) bool { return allow }
	s, err := New(cfg)
	must(t, err)

	h, err := s.Handler(origin, pair.session, pair.csrf)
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
		r := httptest.NewRequest(method, apiOrigin+path, strings.NewReader(data))
		if path == login {
			r.Host = "proxy.example.org"
		}
		r.Header.Set("X-Forwarded-Proto", forwarded)
		r.Header.Set("Forwarded", "proto="+forwarded)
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
			pair.check(t, resp.Cookies(), s, true)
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
		pair.check(t, cookies, s, false)
		var token string
		for _, c := range cookies {
			if c.Name == pair.csrf {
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
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(time.Minute)
	start(login, 200)
	for _, c := range cookies {
		for _, prior := range old {
			if c.Name == prior.Name && (c.Value == prior.Value || !c.Expires.Equal(prior.Expires.Add(time.Minute))) {
				t.Fatal("grant not refreshed")
			}
		}
	}
	fresh := cookies
	cookies = old
	request("DELETE", current, "", 403, "forbidden")
	for _, c := range old {
		if c.Name == pair.csrf {
			c.Value = proof
		}
	}
	request("DELETE", current, "", 403, "forbidden")
	cookies = fresh
	from = apiOrigin
	request("DELETE", current, "", 403, "forbidden")
	from = origin
	request("GET", current, "", 200, "")
	request("DELETE", current, "", 204, "")
	for _, c := range fresh {
		if c.HttpOnly {
			_, err := s.Current(t.Context(), c.Value)
			expectError(t, err, ErrUnauthorized)
		}
	}
	start(login, 200)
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

func TestHandlerOrigin(t *testing.T) {
	s := new(Service)
	for _, host := range []string{"localhost", "LOCALHOST", "a-b.Nested.LocalHost", "127.0.0.0", "127.0.0.1", "127.255.255.255", "[::1]"} {
		for _, port := range []string{"", ":3000"} {
			t.Run(host+port, func(t *testing.T) {
				_, err := s.Handler("http://"+host+port, "wishlist_session", "wishlist_csrf")
				must(t, err)
			})
		}
	}
	for _, host := range []string{
		"localhost.example.org", "127.0.0.1.example.org", "notlocalhost", "NOTLOCALHOST",
		"LOCALHOST.EXAMPLE", "example.org", "192.168.1.1", "0.0.0.0", "126.255.255.255",
		"128.0.0.0", "[::]", "[::ffff:127.0.0.1]", "[::2]",
	} {
		t.Run(host, func(t *testing.T) {
			_, err := s.Handler("http://"+host, "sid", "csrf")
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "HTTPS is required outside loopback") {
				t.Fatalf("expected HTTPS guidance, got %v", err)
			}
		})
	}
	for _, origin := range []string{
		"http://", "http://:3000", "http://.localhost", "http://a..localhost",
		"http://-x.localhost", "http://x_.localhost", "http://[localhost]",
		"http://\u212A.localhost",
		"http://[127.0.0.1]", "http://::1", "http://[::1%25lo]", "http://localhost:",
		"http://localhost:abc", "http://localhost:65536", "http://localhost:80:80",
		"http://user@localhost", "http://localhost/", "http://localhost?",
		"http://localhost#", "ftp://localhost", "HTTP://localhost",
	} {
		t.Run(origin, func(t *testing.T) {
			_, err := s.Handler(origin, "sid", "csrf")
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("expected invalid origin, got %v", err)
			}
		})
	}
}

func TestHandlerLocalCookieNames(t *testing.T) {
	s := new(Service)
	for _, name := range []string{"", "bad name", "bad=name", "same", "__Host-id", "__SECURE-id", "__hTtp-id", "__Host-Http-id"} {
		t.Run(name, func(t *testing.T) {
			for _, names := range [][2]string{{name, "same"}, {"same", name}} {
				if _, err := s.Handler("http://localhost", names[0], names[1]); !errors.Is(err, ErrInvalid) {
					t.Fatalf("expected invalid cookie names, got %v", err)
				}
			}
		})
	}
}

func TestHandlerCookieNames(t *testing.T) {
	s := new(Service)
	for _, origin := range []string{"https://example.org", "https://localhost"} {
		for _, names := range [][2]string{
			{"sid", "__Host-proof"},
			{"__Host-sid", "csrf"},
			{"__host-sid", "__Host-proof"},
			{"__Host-sid", "__Host-sid"},
			{"__Host-", "__Host-proof"},
			{"__Host-sid", "__Host-bad name"},
		} {
			if _, err := s.Handler(origin, names[0], names[1]); err != ErrInvalid {
				t.Errorf("Handler with %q returned %v, want ErrInvalid", names, err)
			}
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
			cookiePair{"__Host-sid", "__Host-proof", true}.check(t, cookies, s, false)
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
	post(begin, "", 403, "fresh_authentication_required", nil)
	cookies = nil
	csrf = ""
	var ch api.Challenge
	pending := startMobileLogin(t, s)
	post(login, credentials, 202, "", &ch)
	mobileCall(t, pending.service, "POST", mobileConfirm, http.Header{"Origin": {origin}}, pending.input, 401, "unauthorized", nil)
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
	pending.resume(t, cookies)
	if account.Email != factorEmail || csrf == saved {
		t.Fatal("completion")
	}
	post(complete, body, 401, "unauthorized", nil)
	var regenerated api.RecoveryCodes
	post("/v1/accounts/current/totp/recovery-codes", "", 200, "", &regenerated)
	if len(regenerated.RecoveryCodes) != 10 {
		t.Fatal("missing replacement codes")
	}
	post(login, credentials, 202, "", &ch)
	replay := `{"challenge":"` + ch.Challenge + `","recovery_code":"` + codes.RecoveryCodes[1] + `"}`
	for range 4 {
		post(complete, replay, 401, "unauthorized", nil)
	}
	post(complete, replay, 429, "limited", nil)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(15 * time.Minute)
	post(complete, replay, 401, "unauthorized", nil)
	post(disable, `{"current_password":"synthetic example","recovery_code":"`+regenerated.RecoveryCodes[1]+`"}`, 204, "", nil)
	pending = startMobileLogin(t, s)
	post(login, credentials, 200, "", &account)
	pending.resume(t, cookies)
}

func TestPasskeyHTTP(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	ctx := t.Context()
	handler, err := s.Handler(rpOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	const keys = "/v1/accounts/current/passkeys"
	const reg = keys + "/registration"
	const login = "/v1/sessions/passkeys"
	const complete = "/v1/sessions/complete"
	origins, csrf, token := []string{rpOrigin}, g.CSRF, g.Token
	var browser string
	var pending mobileLogin
	request := func(method, path string, body []byte, status int) []byte {
		if path == login+"/begin" && status == 200 {
			pending = startMobileLogin(t, s)
		}
		t.Helper()
		r := httptest.NewRequest(method, path, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header["Origin"] = origins
		r.Header.Set("X-CSRF-Token", csrf)
		for name, value := range map[string]string{"__Host-sid": token, "__Host-proof": csrf, "__Host-passkey": browser} {
			if value != "" {
				r.AddCookie(&http.Cookie{Name: name, Value: value})
			}
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		resp := w.Result()
		t.Cleanup(func() { _ = resp.Body.Close() })
		if w.Code != status {
			t.Fatalf("%s got %d want %d", path, w.Code, status)
		}
		if status >= 400 {
			var problem api.Problem
			must(t, json.Unmarshal(w.Body.Bytes(), &problem))
			if problem.Status != status || problem.Code == "" || resp.Header.Get("Content-Type") != "application/problem+json" {
				t.Fatal("problem")
			}
		}
		binding, sessionCookies := false, 0
		for _, c := range resp.Cookies() {
			if c.Name == "__Host-passkey" {
				binding = true
				if !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Domain != "" {
					t.Fatal("ceremony cookie")
				}
				if strings.HasSuffix(path, "/begin") {
					if c.MaxAge != 300 || c.Value == "" {
						t.Fatal("expiry")
					}
				} else if c.MaxAge != -1 || c.Value != "" {
					t.Fatal("cookie retained")
				}
				browser = c.Value
			} else {
				lifetime := s.cfg.Lifetime
				if status == 204 {
					lifetime = 0
				}
				checkCookie(t, c, c.Name, http.SameSiteLaxMode, lifetime, s.cfg.Clock.Now(), true, c.Name != "__Host-proof")
				sessionCookies++
				switch c.Name {
				case "__Host-sid":
					token = c.Value
				case "__Host-proof":
					csrf = c.Value
				default:
					t.Fatal("cookie name")
				}
			}
		}
		if binding != (strings.HasSuffix(path, "/begin") && status == 200 || strings.HasSuffix(path, "/finish") && len(origins) == 1 && origins[0] == rpOrigin) {
			t.Fatal("cookie binding")
		}
		want := 0
		if (path == complete || path == login+"/finish") && status == 200 || path == "/v1/sessions/current" && status == 204 {
			want = 2
		}
		if (path == login+"/finish" || path == complete) && status == 200 {
			pending.resume(t, []*http.Cookie{{Name: "__Host-sid", Value: token}, {Name: "__Host-proof", Value: csrf}})
		}
		if sessionCookies != want {
			t.Fatalf("%s session cookies %d", path, sessionCookies)
		}
		return w.Body.Bytes()
	}
	origins = []string{"https://other.example.org"}
	request("POST", reg+"/begin", nil, 403)
	origins = []string{rpOrigin}
	csrf = ""
	request("POST", reg+"/begin", nil, 403)
	csrf = g.CSRF
	checkFinishOrigin := func(path string, flags byte) []byte {
		t.Helper()
		opts := request("POST", path+"/begin", nil, 200)
		body := f.response(t, opts, flags, 0)
		for _, invalid := range [][]string{nil, {rpOrigin, rpOrigin}, {"https://other.example.org"}} {
			origins = invalid
			request("POST", path+"/finish", body, 403)
		}
		origins = []string{rpOrigin}
		return body
	}
	body := append(checkFinishOrigin(reg, 77), bytes.Repeat([]byte(" "), 5000)...)
	var key api.Passkey
	must(t, json.Unmarshal(request("POST", reg+"/finish", body, 201), &key))
	if key.Id != encodeID(f.id) || !key.CreatedAt.Equal(s.cfg.Clock.Now()) {
		t.Fatal("key metadata")
	}
	var list api.Passkeys
	must(t, json.Unmarshal(request("GET", keys, nil, 200), &list))
	if len(list.Items) != 1 || list.Items[0] != key {
		t.Fatal("list")
	}
	extra := f
	extra.id = []byte("extra")
	must(t, enrollKey(t, s, g, extra))
	must(t, json.Unmarshal(request("GET", keys+"?limit=1", nil, 200), &list))
	if len(list.Items) != 1 || list.Items[0].Id != encodeID(extra.id) || list.NextCursor != list.Items[0].Id {
		t.Fatal("first page")
	}
	must(t, json.Unmarshal(request("GET", keys+"?limit=1&cursor="+list.NextCursor, nil, 200), &list))
	if len(list.Items) != 1 || list.Items[0] != key || list.NextCursor != "" {
		t.Fatal("final page")
	}
	for _, query := range []string{"limit=0", "limit=-1", "limit=65", "limit=x", "limit=", "limit=1&limit=2", "cursor=", "cursor=A", "cursor=AB", "cursor=AA==", "cursor=AA&cursor=AQ", "cursor=%zz"} {
		request("GET", keys+"?"+query, nil, 400)
	}
	const proofPath = "/v1/accounts/current/credential-changes/passkeys"
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(11 * time.Minute)
	target := keys + "/" + encodeID(extra.id)
	request("DELETE", target, nil, 403)
	request("POST", proofPath+"/begin", []byte(`{"operation":"unknown"}`), 400)
	opts := request("POST", proofPath+"/begin", []byte(`{"operation":"remove_passkey"}`), 200)
	var challenge api.Challenge
	must(t, json.Unmarshal(request("POST", proofPath+"/finish", f.response(t, opts, 13, 0), 202), &challenge))
	proofBody := []byte(`{"challenge":"` + challenge.Challenge + `"}`)
	request("POST", reg+"/begin", proofBody, 401)
	request("DELETE", target, proofBody, 204)
	request("DELETE", keys+"/"+key.Id, proofBody, 401)
	another, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	token, csrf = another.Token, another.CSRF
	must(t, json.Unmarshal(request("GET", keys, nil, 200), &list))
	if len(list.Items) != 0 {
		t.Fatal("foreign keys")
	}
	request("DELETE", keys+"/"+key.Id, nil, 401)
	token, csrf = g.Token, g.CSRF
	request("DELETE", "/v1/sessions/current", nil, 204)
	signIn := func(flags byte, status int) string {
		t.Helper()
		opts := request("POST", login+"/begin", nil, 200)
		result := request("POST", login+"/finish", f.response(t, opts, flags, 0), status)
		if status == 202 {
			var ch api.Challenge
			must(t, json.Unmarshal(result, &ch))
			if ch.Challenge == "" || !ch.ExpiresAt.Equal(s.cfg.Clock.Now().Add(5*time.Minute)) {
				t.Fatal("challenge")
			}
			return ch.Challenge
		}
		var account api.Account
		must(t, json.Unmarshal(result, &account))
		if account.Id != g.Account.ID {
			t.Fatal("account")
		}
		return ""
	}
	failedOptions := request("POST", login+"/begin", nil, 200)
	failedBrowser := browser
	request("POST", login+"/finish", make([]byte, 65537), 413)
	browser = failedBrowser
	request("POST", login+"/finish", f.response(t, failedOptions, 9, 0), 401)
	request("POST", login+"/finish", checkFinishOrigin(login, 9), 200)
	signIn(9, 200)
	setup, err := s.BeginTOTP(ctx, token, csrf, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, token, csrf, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	signIn(13, 200)
	ch := signIn(9, 202)
	prove := func(ch, code string, status int) {
		t.Helper()
		data, err := json.Marshal(map[string]string{"challenge": ch, "recovery_code": code})
		must(t, err)
		request("POST", complete, data, status)
	}
	prove(ch, codes.Codes[0], 200)
	prove(ch, codes.Codes[1], 401)
	_, err = pool.Exec(ctx, "UPDATE passkey_credentials SET uv_initialized=false")
	must(t, err)
	ch = signIn(13, 202)
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL WHERE id=$1", g.Account.ID)
	must(t, err)
	request("DELETE", keys+"/"+key.Id, nil, 409)
	prove(ch, codes.Codes[1], 200)
	ch = signIn(13, 202)
	spare := f
	spare.id = []byte("alternate")
	must(t, enrollKey(t, s, Grant{Token: token, CSRF: csrf}, spare))
	request("DELETE", keys+"/"+key.Id, nil, 204)
	prove(ch, codes.Codes[2], 401)
}

func TestOIDCHTTP(t *testing.T) {
	for _, issuer := range []string{"https://accounts.google.com", appleIssuer, tenantIssuer("common")} {
		t.Run(issuer, func(t *testing.T) {
			ctx := t.Context()
			base, err := NewWithTOTP(config(NewPostgres(database(t))), testKeys())
			must(t, err)
			s, f := testProvider(t, base, issuer)
			s, err = deleting(t, s).WithOIDCReturn("/app/resume")
			must(t, err)
			_, err = s.Handler(appOrigin, "__Host-oidc", "__Host-proof")
			expectError(t, err, ErrInvalid)
			h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			const login = "/v1/sessions/oidc/start"
			const link = "/v1/accounts/current/oidc/start"
			const path = "/v1/oidc/demo/callback"
			const choice = `{"provider":"demo"}`
			const results = "/v1/oidc/results"
			var redirect bool
			var body string
			var current Grant
			var browser *http.Cookie
			var pair []*http.Cookie
			mode := http.SameSiteLaxMode
			if issuer == appleIssuer {
				mode = http.SameSiteNoneMode
			}
			call := func(method, target, origin, body string, want int) *http.Response {
				t.Helper()
				r := httptest.NewRequest(method, appOrigin+target, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				if method == "POST" && strings.HasPrefix(target, path) {
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if origin != "" {
					r.Header.Set("Origin", origin)
				}
				if strings.HasPrefix(target, path) {
					for _, c := range append(pair, browser) {
						if c != nil && c.Secure && (c.SameSite == http.SameSiteNoneMode || method == "GET" && c.SameSite == http.SameSiteLaxMode) {
							r.AddCookie(c)
						}
					}
				}
				if target == results && browser != nil {
					r.AddCookie(browser)
				}
				if (target == results || target == login || strings.HasPrefix(target, "/v1/accounts/current/")) && current.Token != "" {
					r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: current.Token})
					r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: current.CSRF})
					r.Header.Set("X-CSRF-Token", current.CSRF)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want {
					t.Fatalf("%s expected %d got %d", method, want, w.Code)
				}
				res := w.Result()
				t.Cleanup(func() { must(t, res.Body.Close()) })
				if strings.HasPrefix(target, path) && (want == 400 || want == 403 || want == 405 || want == 413) && len(res.Header.Values("Set-Cookie")) != 0 {
					t.Fatal("rejected callback changed cookies")
				}
				return res
			}
			call("POST", login, "https://other.example.org", choice, 403)
			call("POST", login, appOrigin, `{"provider":"other"}`, 400)
			call("POST", login, appOrigin, `{"provider":"demo","invited_signup":null}`, 400)
			call("POST", login, appOrigin, `{"provider":"demo","invited_signup":{}}`, 403)
			call("POST", link, appOrigin, choice, 401)
			linkChoice := choice
			start := func(target string) string {
				t.Helper()
				input := choice
				if target == link {
					input = linkChoice
				}
				if strings.Contains(target, "credential-changes") {
					input = `{"provider":"demo","operation":"link_oidc"}`
				}
				if redirect {
					input = strings.TrimSuffix(input, "}") + `,"redirect":true}`
				}
				res := call("POST", target, appOrigin, input, 200)
				var data api.Authorization
				must(t, json.NewDecoder(res.Body).Decode(&data))
				if redirect != (data.AttemptId != nil) {
					t.Fatal("wrong callback mode")
				}
				if redirect {
					body = `{"attempt_id":"` + data.AttemptId.String() + `"}`
				}
				f.prepare(t, data.AuthorizationUrl)
				if len(res.Cookies()) != 1 {
					t.Fatal("start cookie")
				}
				browser = res.Cookies()[0]
				checkCookie(t, browser, "__Host-oidc", mode, 5*time.Minute, s.cfg.Clock.Now(), true, true)
				return "state=" + f.params.Get("state")
			}
			callback := func(data string, want int, consumed bool) *http.Response {
				t.Helper()
				var res *http.Response
				if issuer == appleIssuer {
					res = call("POST", path, issuer, data, want)
				} else {
					res = call("GET", path+"?"+data, "", "", want)
				}
				cookies := res.Cookies()
				if !consumed {
					if len(res.Header.Values("Set-Cookie")) != 0 {
						t.Fatal("unmatched callback changed cookies")
					}
					return res
				}
				if len(cookies) == 0 || cookies[0].Name != "__Host-oidc" || cookies[0].MaxAge != -1 || want != 200 && len(cookies) != 1 {
					t.Fatal("callback cookies")
				}
				checkCookie(t, cookies[0], "__Host-oidc", mode, 0, s.cfg.Clock.Now(), true, true)
				return res
			}
			finish := func(data string, want int) *http.Response { t.Helper(); return callback(data, want, true) }
			state := start(login)
			if issuer == appleIssuer {
				call("GET", path, "", "", 405)
				call("POST", path, appOrigin, state, 403)
				call("POST", path, issuer, strings.Repeat("x", 8193), 413)
			} else {
				call("POST", path, appleIssuer, state, 405)
				call("GET", path+"?"+strings.Repeat("x", 8193), "", "", 413)
			}
			callback(state+"&code=approved&error=refused", 400, false)
			callback(state+"&code=approved&code=other", 400, false)
			finish(state+"&error=refused", 401)
			callback(state+"&code=approved", 401, false)
			finish(start(login)+"&code=bad", 401)
			state = start(login)
			proof := browser
			callback("state="+session.New()+"&code=approved", 401, false)
			callback(state+"&code="+strings.Repeat("x", 4097), 400, false)
			other := *browser
			other.Value = session.New()
			browser = &other
			callback(state+"&code=approved", 401, false)
			browser = nil
			callback(state+"&code=approved", 401, false)
			browser = proof
			result := finish(state+"&code=approved", 200)
			pair = result.Cookies()[1:]
			cookiePair{"__Host-sid", "__Host-proof", true}.check(t, pair, s, false)
			for _, c := range pair {
				if c.Name == "__Host-sid" {
					current.Token = c.Value
				} else {
					current.CSRF = c.Value
				}
			}
			callback(state+"&code=approved", 401, false)
			account, err := s.Current(ctx, current.Token)
			must(t, err)
			var returned api.Account
			must(t, json.NewDecoder(result.Body).Decode(&returned))
			if account.ID != returned.Id || !strings.EqualFold(account.Email, "new@example.org") {
				t.Fatal("wrong provider account")
			}
			if issuer == tenantIssuer("common") {
				const unlink = "/v1/accounts/current/oidc/unlink"
				call("POST", unlink, appOrigin, `{"provider":"demo","subject":"person"}`, 400)
				call("POST", unlink, appOrigin, `{"provider":"demo","subject":"person","issuer":"wrong"}`, 400)
				f.claims["tid"], f.claims["iss"] = personalTenant, tenantIssuer(personalTenant)
				finish(start(link)+"&code=approved", 204)
				page, err := s.AccountSignInMethods(ctx, current.Token, 1, "")
				must(t, err)
				item := page.Identities.Items[0]
				if !item.Removable || item.Issuer == nil || page.Identities.NextCursor == "" {
					t.Fatal("missing tenant alternative")
				}
				call("POST", unlink, appOrigin, `{"provider":"demo","subject":"person","issuer":"`+tenantIssuer(personalTenant)+`"}`, 204)
				call("POST", unlink, appOrigin, `{"provider":"demo","subject":"person","issuer":"`+tenantIssuer(tenantID)+`"}`, 409)
				f.claims["tid"], f.claims["iss"] = tenantID, tenantIssuer(tenantID)
			} else {
				call("POST", "/v1/accounts/current/oidc/unlink", appOrigin, `{"provider":"demo","subject":"person"}`, 409)
			}
			f.claims["sub"] = "second"
			state = start(link)
			finish(state+"&code=approved", 204)
			redirect = true
			f.claims["sub"] = "linked"
			delayed := start(link)
			old := body
			state = start(link)
			callback(delayed+"&code=approved", 401, false)
			callback(state+"&code=approved", 303, false)
			callback(state+"&code=approved", 401, false)
			take := func(want int) *http.Response {
				t.Helper()
				res := call("POST", results, appOrigin, body, want)
				if len(res.Cookies()) != 0 {
					t.Fatal("unexpected cookie on redemption")
				}
				return res
			}
			call("POST", results, appOrigin, old, 410)
			latest := browser
			browser = nil
			take(410)
			browser = latest
			valid := current.CSRF
			current.CSRF = session.New()
			take(403)
			current.CSRF = valid
			take(204)
			take(410)
			setup, err := s.BeginTOTP(ctx, current.Token, current.CSRF, CredentialProof{})
			must(t, err)
			f.claims["sub"] = "pending-link"
			callback(start(link)+"&code=approved", 303, false)
			codes, err := s.ConfirmTOTP(ctx, current.Token, current.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
			must(t, err)
			_, err = s.Current(ctx, current.Token)
			must(t, err)
			var stale api.Problem
			must(t, json.NewDecoder(take(410).Body).Decode(&stale))
			if stale.Code != "oidc_stale" {
				t.Fatalf("invalidated link returned %s", stale.Code)
			}
			f.claims["sub"] = "second"
			redirect = false
			finish(start(login)+"&code=approved", 202)
			call("POST", link, appOrigin, choice, 403)
			const reauth = "/v1/accounts/current/credential-changes/oidc/start"
			f.claims["auth_time"] = s.cfg.Clock.Now().Unix()
			redirect = true
			const deletion = "/v1/accounts/current/deletion/oidc/start"
			for _, tc := range []struct{ target, kind string }{{login, "login"}, {reauth, "credential"}, {deletion, "deletion"}} {
				callback(start(tc.target)+"&code=approved", 303, false)
				token := current.Token
				current.Token = session.New()
				take(410)
				current.Token = token
				var challenge api.ReturnChallenge
				must(t, json.NewDecoder(take(202).Body).Decode(&challenge))
				if challenge.Challenge == "" || string(challenge.Kind) != tc.kind || !challenge.ExpiresAt.Equal(s.cfg.Clock.Now().Add(5*time.Minute)) || (tc.kind == "credential") != (challenge.Operation != nil) || challenge.Operation != nil && string(*challenge.Operation) != "link_oidc" {
					t.Fatal("wrong result challenge")
				}
				take(410)
			}
			callback(start(login)+"&code=approved", 303, false)
			c := s.cfg.Clock.(*clock)
			c.now = c.now.Add(time.Minute)
			take(410)
			f.claims["auth_time"] = c.now.Unix()
			redirect = false
			res := finish(start(reauth)+"&code=approved", 202)
			var auth api.Challenge
			must(t, json.NewDecoder(res.Body).Decode(&auth))
			if auth.Challenge == "" {
				t.Fatal("missing proof")
			}
			call("POST", link, appOrigin, `{"provider":"demo","challenge":"`+auth.Challenge+`"}`, 401)
			linkChoice = `{"provider":"demo","challenge":"` + auth.Challenge + `","recovery_code":"` + codes.Codes[0] + `"}`
			redirect = true
			callback(start(deletion)+"&code=approved", 303, false)
			staleBrowser, staleBody := browser, body
			redirect = false
			state = start(link)
			must(t, s.Logout(ctx, current.Token, current.CSRF))
			f.claims["sub"] = "third"
			finish(state+"&code=approved", 401)
			browser, body = staleBrowser, staleBody
			take(410)
			state = start(login)
			c.now = c.now.Add(5 * time.Minute)
			callback(state+"&code=approved", 401, false)
		})
	}
}

type unavailableMailStore struct {
	Store
	MailStore
}

func (unavailableMailStore) MailCandidate(context.Context, [32]byte, MailPurpose, time.Time) (Credential, error) {
	return Credential{}, context.Canceled
}

func TestMailLookupFailure(t *testing.T) {
	s, err := NewWithMail(config(unavailableMailStore{}), new(mailbox).config(t.Context()))
	must(t, err)
	const origin = "https://example.org"
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	body := `{"token":"` + strings.Repeat("A", 43) + `"}`
	r := httptest.NewRequest(http.MethodPost, "/v1/email-confirmations/confirm", strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	var problem api.Problem
	must(t, json.Unmarshal(w.Body.Bytes(), &problem))
	if w.Code != 500 || problem.Code != "internal" || strings.Contains(w.Body.String(), context.Canceled.Error()) {
		t.Fatalf("expected generic internal error, got status %d", w.Code)
	}
}

func TestMailHTTP(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	b := new(mailbox)
	mc := b.config(ctx)
	var job func(context.Context)
	refuse, limited, denied := false, false, false
	mc.Submit = func(f func(context.Context)) bool {
		if refuse {
			return false
		}
		job = f
		return true
	}
	cfg.Allow = func(context.Context, string) bool { return !limited }
	cfg.Admit = func(context.Context, Account) bool { return !denied }
	s, err := NewWithMail(cfg, mc)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	const origin = "https://example.org"
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	const request = "/v1/accounts/current/email-confirmation"
	const confirm = "/v1/email-confirmations/confirm"
	const reset = "/v1/password-resets"
	const redeem = reset + "/confirm"
	const address = `{"email":"reader@example.org"}`
	from, proof := origin, ""
	authenticated := false
	call := func(method, path, body string, status int) http.Header {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		if authenticated {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: g.Token})
			r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
			r.Header.Set("X-CSRF-Token", proof)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || len(w.Header().Values("Set-Cookie")) != 0 || status < 300 && w.Body.Len() != 0 {
			t.Fatalf("%s got %d want %d", path, w.Code, status)
		}
		return w.Header()
	}
	call("POST", "/v1/invitations/confirmations", `{}`, 404)
	call("POST", "/v1/email-sign-ins", `{"email":"reader@example.org","invited_signup":{}}`, 202)
	if job != nil {
		t.Fatal("disabled invitation queued ordinary mail")
	}
	for _, path := range []string{request, confirm, reset, redeem} {
		call("GET", path, "", 405)
		from = "https://other.example.org"
		call("POST", path, "", 403)
		from = origin
		call("POST", path, strings.Repeat("x", 4097), 413)
		call("POST", path, "{}", 400)
	}
	call("POST", request, "", 401)
	authenticated = true
	call("POST", request, "", 403)
	proof = g.CSRF
	call("POST", request, address, 400)
	call("POST", reset, `{"email":"invalid"}`, 400)
	headers := call("POST", reset, address, 202)
	job(ctx)
	call("POST", request, "", 202)
	job(ctx)
	authenticated = false
	link := b.take(t, Confirmation, factorEmail)
	data := `{"token":"` + link.Token + `"}`
	call("POST", confirm, data, 204)
	call("POST", confirm, data, 400)
	generic := func(body string, queued bool) {
		t.Helper()
		job = nil
		if !reflect.DeepEqual(headers, call("POST", reset, body, 202)) || queued != (job != nil) {
			t.Fatal("reset response or dispatch")
		}
		if job != nil {
			job(ctx)
		}
	}
	generic(`{"email":"missing@example.org"}`, true)
	limited = true
	generic(address, false)
	limited = false
	refuse = true
	generic(address, false)
	refuse = false
	denied = true
	generic(address, true)
	denied = false
	// The worker cannot start until ServeHTTP returns and releases the job.
	generic(address, true)
	link = b.take(t, PasswordReset, factorEmail)
	data = `{"token":"` + link.Token + `","newPassword":"updated phrase"}`
	call("POST", redeem, data, 204)
	call("POST", redeem, data, 400)
	off, err := New(cfg)
	must(t, err)
	h, err = off.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	generic(address, false)
}

type gatedMailStore struct {
	Store
	MailStore
	entered, release chan struct{}
}

func (g gatedMailStore) Find(ctx context.Context, key string) (Credential, error) {
	close(g.entered)
	<-g.release
	return g.Store.Find(ctx, key)
}

func TestResetResponseBeforeLookupCompletes(t *testing.T) {
	ctx := t.Context()
	store := NewPostgres(database(t))
	gate := gatedMailStore{store, store.(MailStore), make(chan struct{}), make(chan struct{})}
	done := make(chan struct{})
	mc := new(mailbox).config(ctx)
	mc.Submit = func(f func(context.Context)) bool {
		go func() { f(ctx); close(done) }()
		<-gate.entered
		return true
	}
	s, err := NewWithMail(config(gate), mc)
	must(t, err)
	const origin = "https://example.org"
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	r := httptest.NewRequest("POST", "/v1/password-resets", strings.NewReader(`{"email":"reader@example.org"}`))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", origin)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	close(gate.release)
	<-done
	if w.Code != 202 || w.Body.Len() != 0 {
		t.Fatal("reset response")
	}
}

func TestAPIKeyHTTP(t *testing.T) {
	t.Parallel()
	base, _, g, _ := passkeySetup(t)
	policy := keyPolicy()
	policy.Limit = 1
	s, err := base.WithAPIKeys(policy)
	must(t, err)
	const origin = "https://example.org"
	const path = "/v1/accounts/current/api-keys"
	const body = `{"name":"demo","scope":"read","expires_at":"2031-01-01T00:00:00Z"}`
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	sid, proof, from := g.Token, g.CSRF, origin
	var secret string
	request := func(method, url, data string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, url, strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", from)
		if sid != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: sid})
		}
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
		r.Header.Set("X-CSRF-Token", proof)
		if secret != "" {
			r.Header.Set("Authorization", "Bearer "+secret)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("%s %s got %d want %d or wrong headers", method, url, w.Code, status)
		}
		if status >= 400 {
			var problem api.Problem
			must(t, json.Unmarshal(w.Body.Bytes(), &problem))
			if w.Header().Get("Content-Type") != "application/problem+json" || int(problem.Status) != status || problem.Code == "" {
				t.Fatal("problem")
			}
		}
		if status != 201 && (strings.Contains(w.Body.String(), "secret") || strings.Contains(w.Body.String(), "hash") || secret != "" && strings.Contains(w.Body.String(), secret)) {
			t.Fatal("disclosure")
		}
		return w
	}
	off, err := New(s.cfg)
	must(t, err)
	enabled := h
	h, err = off.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	request("GET", path, "", 404)
	h = enabled
	sid = ""
	request("POST", path, body, 401)
	sid = g.Token
	proof = ""
	request("POST", path, body, 403)
	proof = g.CSRF
	from = "https://other.example.org"
	request("POST", path, body, 403)
	from = origin
	for _, data := range []string{`{}`, `{"name":" ","scope":"read"}`, `{"name":"x","scope":"read","expires_at":"bad"}`, `{"name":"x","scope":"read","scope":"write"}`} {
		request("POST", path, data, 400)
	}
	request("POST", path, `{"name":"x","scope":"read","current_password":"wrong"}`, 401)
	for _, fields := range []string{`"totp_code":"123456"`, `"current_password":null`, `"current_password":""`, `"current_password":"wrong","challenge":"wrong"`} {
		request("POST", path, `{"name":"x","scope":"read",`+fields+`}`, 400)
	}
	request("POST", path, `{"name":"x","scope":"admin"}`, 403)
	var grant api.APIKeyGrant
	must(t, json.Unmarshal(request("POST", path, body, 201).Body.Bytes(), &grant))
	secret = grant.Secret
	if len(secret) != 46 || grant.Key.ExpiresAt == nil {
		t.Fatal("creation")
	}
	request("POST", path, body, 409)
	var page api.APIKeys
	must(t, json.Unmarshal(request("GET", path+"?limit=1", "", 200).Body.Bytes(), &page))
	if len(page.Items) != 1 || !reflect.DeepEqual(page.Items[0], grant.Key) {
		t.Fatal("metadata")
	}
	item := path + "/" + grant.Key.Id.String()
	request("GET", path+"?limit=0", "", 400)
	request("GET", path+"?cursor=x", "", 400)
	request("DELETE", path+"/bad", "", 400)
	request("DELETE", item+"/more", "", 404)
	if request("GET", item, "", 405).Header().Get("Allow") != "DELETE" || request("PUT", path, "", 405).Header().Get("Allow") != "GET, POST" {
		t.Fatal("allow")
	}
	sid = secret
	request("GET", "/v1/sessions/current", "", 401)
	request("GET", path, "", 401)
	request("POST", path, body, 401)
	request("DELETE", item, "", 401)
	sid = g.Token
	proof = "wrong"
	request("DELETE", item, "", 403)
	proof = g.CSRF
	request("DELETE", path+"/54e54171-64ac-4739-a5b1-bb88ee9a78a3", "", 204)
	request("DELETE", item, "", 204)
	s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(11 * time.Minute)
	var refusal api.Problem
	must(t, json.Unmarshal(request("POST", path, body, 403).Body.Bytes(), &refusal))
	if refusal.Code != "fresh_authentication_required" {
		t.Fatal(refusal.Code)
	}
	request("POST", path, `{"name":"demo","scope":"read","current_password":"synthetic example"}`, 201)
	_, err = s.VerifyAPIKey(t.Context(), secret, "mcp", "read")
	expectError(t, err, ErrUnauthorized)
}

func TestForeignAPIKeyHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	base, err := New(config(NewPostgres(database(t))))
	must(t, err)
	s, err := base.WithAPIKeys(keyPolicy())
	must(t, err)
	owner, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	other, err := s.Signup(ctx, "another@example.org", factorPassword)
	must(t, err)
	grant, err := s.CreateAPIKey(ctx, owner.Token, owner.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	const origin = "https://example.org"
	h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
	must(t, err)
	r := httptest.NewRequest(http.MethodDelete, "/v1/accounts/current/api-keys/"+grant.Key.ID.String(), nil)
	r.Header.Set("Origin", origin)
	r.Header.Set("X-CSRF-Token", other.CSRF)
	r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: other.Token})
	r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: other.CSRF})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Fatalf("foreign key deletion returned %d with %d bytes", w.Code, w.Body.Len())
	}
	principal, err := s.VerifyAPIKey(ctx, grant.Secret(), "mcp", "read")
	must(t, err)
	if principal.Account.ID != owner.Account.ID || principal.KeyID != grant.Key.ID {
		t.Fatal("wrong key owner or ID")
	}
}

func TestDeletionHTTP(t *testing.T) {
	ctx := t.Context()
	s, pool, g, _ := passkeySetup(t)
	s, _ = testProvider(t, s, "https://accounts.google.com")
	const path = "/v1/accounts/current/deletion"
	const data = `{"current_password":"synthetic example"}`
	origin, csrf, token := appOrigin, g.CSRF, g.Token
	service := s
	request := func(suffix, body string, want int) {
		t.Helper()
		handler, err := service.Handler(appOrigin, "__Host-sid", "__Host-proof")
		must(t, err)
		r := httptest.NewRequest("POST", path+suffix, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: token})
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("%s got %d want %d", suffix, w.Code, want)
		}
		cookies := w.Result().Cookies()
		if want == 202 {
			cookiePair{"__Host-sid", "__Host-proof", true}.check(t, cookies, s, true)
			if w.Body.String() != "{\"status\":\"accepted\"}\n" {
				t.Fatal("outcome", w.Body)
			}
		} else {
			if w.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatal("expected problem")
			}
			for _, c := range cookies {
				if c.Name == "__Host-sid" || c.Name == "__Host-proof" {
					t.Fatal("premature clear")
				}
			}
		}
	}
	request("", data, 404)
	service = deleting(t, s)
	for suffix, body := range map[string]string{"": data, "/passkeys/begin": "", "/passkeys/finish": "{}", "/oidc/start": `{"provider":"demo"}`} {
		origin = "https://other.example.org"
		request(suffix, body, 403)
		origin = appOrigin
		token = ""
		request(suffix, body, 401)
		token = g.Token
		csrf = ""
		request(suffix, body, 403)
		csrf = g.CSRF
	}
	request("", `{"account":"other"}`, 400)
	request("", `{"current_password":"incorrect"}`, 401)
	service.cfg.Allow = func(context.Context, string) bool { return false }
	request("", data, 429)
	service.cfg.Allow = s.cfg.Allow
	service.cfg.Admit = func(context.Context, Account) bool { return false }
	request("", data, 403)
	service.cfg.Admit = s.cfg.Admit
	_, err := pool.Exec(ctx, "ALTER TABLE account_deletions ADD CONSTRAINT refuse CHECK (false)")
	must(t, err)
	request("", data, 500)
	_, err = pool.Exec(ctx, "ALTER TABLE account_deletions DROP CONSTRAINT refuse")
	must(t, err)
	pending, err := service.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	clock := service.cfg.Clock.(*clock)
	spent := authenticator(t, pending.URI, clock.now)
	_, err = service.ConfirmTOTP(ctx, g.Token, g.CSRF, spent)
	must(t, err)
	withCode := func(code string) string {
		return `{"current_password":"synthetic example","totp_code":"` + code + `"}`
	}
	request("", withCode(spent), 401)
	clock.now = clock.now.Add(30 * time.Second)
	request("", withCode(wrongAuthenticatorCode(t, pending.URI, clock.now)), 401)
	request("", withCode(authenticator(t, pending.URI, clock.now)), 202)
	request("", data, 401)
}

func deletionRequest(t *testing.T, s *Service, browser Grant, origin, csrf, method, target, body string, status int, want string) {
	t.Helper()
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	if method != "GET" {
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
	}
	if browser.Token != "" {
		r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: browser.Token})
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: browser.CSRF})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if got := strings.TrimSpace(w.Body.String()); w.Code != status || !strings.Contains(got, want) || want == "" && got != "" {
		t.Fatalf("%s %s got %d %s, want %d %s", method, target, w.Code, got, status, want)
	}
	if target == "/v1/accounts/current/deletion" && want == `{"status":"accepted"}` {
		cookiePair{"__Host-sid", "__Host-proof", true}.check(t, w.Result().Cookies(), s, true)
	} else if len(w.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("unexpected cookie")
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cookies or caching", w.Header())
	}
}

func TestDeletionExpectationHTTP(t *testing.T) {
	t.Parallel()
	for _, required := range []bool{true, false} {
		t.Run("required="+strconv.FormatBool(required), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			on, pool, g, _, b := linkSetup(t, nil)
			on, err := on.WithAPIKeys(keyPolicy())
			must(t, err)
			key, err := on.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
			must(t, err)
			codes := confirmForDeletion(t, on, g).Codes
			other, err := on.CompleteLogin(ctx, challengeFor(t, on), Proof{RecoveryCode: codes[2]})
			must(t, err)
			b.take(t, NewSignIn, factorEmail)
			code := codes[0]
			from, to := silent(on), on
			if !required {
				from, to = to, from
			}
			const path = "/v1/accounts/current/deletion"
			post := func(expected bool, status int, want string) {
				t.Helper()
				body := `{"current_password":"synthetic example","recovery_code":"` + code + `","expected_email_confirmation_required":` + strconv.FormatBool(expected) + `}`
				deletionRequest(t, to, g, appOrigin, g.CSRF, "POST", path, body, status, want)
			}
			access := func() {
				t.Helper()
				checkUntouched(t, on, pool, g, other)
				_, err := on.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
				must(t, err)
				if len(b.messages) != 0 {
					t.Fatal("unexpected mail")
				}
			}
			deletionRequest(t, from, g, appOrigin, g.CSRF, "GET", path, "", 200, `"email_confirmation_required":`+strconv.FormatBool(!required))
			post(!required, 409, `"code":"conflict"`)
			checkDeletionState(t, on, g, true, false)
			access()
			old := requestLink(t, on, g, b, DeletionProof{Password: factorPassword, Factor: Proof{RecoveryCode: codes[1]}})
			post(!required, 409, `"code":"conflict"`)
			_, err = on.PreviewAccountDeletion(ctx, old.Token)
			must(t, err)
			access()
			deletionRequest(t, to, g, appOrigin, g.CSRF, "GET", path, "", 200, `"email_confirmation_required":`+strconv.FormatBool(required))
			if required {
				post(true, 202, `{"status":"confirmation_pending"}`)
				link := b.take(t, DeletionConfirmation, factorEmail)
				_, err = on.PreviewAccountDeletion(ctx, link.Token)
				must(t, err)
				access()
				return
			}
			post(false, 202, `{"status":"accepted"}`)
			for _, grant := range []Grant{g, other} {
				_, err = on.Current(ctx, grant.Token)
				expectError(t, err, ErrUnauthorized)
			}
			_, err = on.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
			expectError(t, err, ErrUnauthorized)
		})
	}
}

func TestDeletionLinkHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var answer error
	s, pool, g, _, b := linkSetup(t, func(context.Context, pgx.Tx, uuid.UUID) error { return answer })
	other, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	const path = "/v1/accounts/current/deletion"
	const preview, confirm = "/v1/account-deletions/preview", "/v1/account-deletions/confirm"
	const proof = `{"current_password":"synthetic example"}`
	origin, csrf := appOrigin, g.CSRF
	browser := g
	call := func(s *Service, method, target, body string, status int, want string) {
		t.Helper()
		deletionRequest(t, s, browser, origin, csrf, method, target, body, status, want)
	}
	off := *s
	off.deletion = nil
	for _, target := range []string{path, preview, confirm} {
		call(&off, "POST", target, "{}", 404, `"code":"missing"`)
	}
	call(s, "GET", preview, "", 405, `"code":"method"`)
	call(s, "GET", path, "", 200, `{"email_confirmation_required":true,"pending":false}`)

	const prefix = `{"current_password":"synthetic example","expected_email_confirmation_required":`
	for _, bad := range []string{`null`, `"false"`, `0`, `[]`, `{}`, `true,"expected_email_confirmation_required":false`} {
		call(s, "POST", path, prefix+bad+"}", 400, `"code":"invalid"`)
	}
	call(s, "POST", path, `{"current_password":"synthetic example","totp_code":"123456","recovery_code":"abcde-23456"}`, 400, `"code":"invalid"`)
	call(s, "POST", path, `{"expected_email_confirmation_required":true}`, 400, `"code":"invalid"`)
	call(s, "POST", path, `{"current_password":"incorrect","expected_email_confirmation_required":false}`, 401, `"code":"unauthorized"`)
	answer = DeletionRefusal("last_owner")
	call(s, "POST", path, prefix+"false}", 409, `"code":"deletion_refused"`)
	call(s, "POST", path, proof, 409, `"reason":"last_owner"`)
	answer = errors.New("private detail")
	call(s, "POST", path, proof, 500, `{"code":"internal","detail":"Internal Server Error","status":500}`)
	answer = nil
	call(s, "POST", path, proof, 202, `{"status":"confirmation_pending"}`)
	link := b.take(t, DeletionConfirmation, factorEmail)
	token := `{"token":"` + link.Token + `"}`
	call(s, "GET", path, "", 200, `{"email_confirmation_required":true,"pending":true}`)

	csrf = other.CSRF
	call(s, "DELETE", path, "", 403, `"code":"forbidden"`)
	csrf = g.CSRF
	origin = "https://other.example.org"
	call(s, "DELETE", path, "", 403, `"code":"forbidden"`)
	call(s, "POST", preview, token, 403, `"code":"forbidden"`)
	call(s, "POST", confirm, token, 403, `"code":"forbidden"`)
	origin = appOrigin
	browser = Grant{}
	call(s, "GET", path, "", 401, `"code":"unauthorized"`)
	call(s, "DELETE", path, "", 401, `"code":"unauthorized"`)
	for _, target := range []string{preview, confirm} {
		call(s, "POST", target, strings.Repeat("x", 4097), 413, `"code":"large"`)
		for _, body := range []string{`{}`, `{"token":"invalid"}`, `{"token":"` + session.New() + `"}`, `{"token":"` + link.Token + `","account":"x"}`} {
			call(s, "POST", target, body, 400, `"code":"invalid"`)
		}
	}
	for range 2 {
		call(s, "POST", preview, token, 200, `{"email":"`+factorEmail+`","expires_at":"2030-01-01T00:30:00Z"}`)
	}
	browser = g
	call(s, "DELETE", path, "", 204, "")
	call(s, "DELETE", path, "", 204, "")
	call(s, "POST", confirm, token, 400, `"code":"invalid"`)

	call(s, "POST", path, proof, 202, `{"status":"confirmation_pending"}`)
	token = `{"token":"` + b.take(t, DeletionConfirmation, factorEmail).Token + `"}`
	// The confirming browser belongs to another account and keeps its session.
	browser = other
	answer = DeletionRefusal("last_owner")
	call(s, "POST", confirm, token, 409, `"reason":"last_owner"`)
	checkUntouched(t, s, pool, g, other)
	answer = nil
	call(s, "POST", confirm, token, 202, `{"status":"accepted"}`)
	call(s, "POST", confirm, token, 400, `"code":"invalid"`)
	_, err = s.Current(ctx, other.Token)
	must(t, err)
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
	csrf = other.CSRF
	call(s, "POST", path, prefix+"true}", 409, `"code":"conflict"`)
	call(s, "POST", path, prefix+"false}", 202, `{"status":"accepted"}`)
}

func TestRecentDeletionBodyHTTP(t *testing.T) {
	t.Parallel()
	b := new(mailbox)
	stub, g := newDeletionStub(nil)
	s := stubService(t, recentStub{stub}, b)
	const path = "/v1/accounts/current/deletion"
	const expected = `"expected_email_confirmation_required"`
	origin, csrf := appOrigin, g.CSRF
	refuse := func(body string, status int, want string) {
		t.Helper()
		deletionRequest(t, s, g, origin, csrf, "POST", path, body, status, want)
		if len(*stub.intents) != 0 || len(b.messages) != 0 {
			t.Fatal("effects of a rejected body", body)
		}
	}
	for _, body := range []string{
		``, `null`, `[]`, `"text"`, `{`, `{} {}`, `{"unknown":true}`,
		`{"totp_code":"123456"}`, `{"recovery_code":"abcde-23456"}`, `{"totp_code":"123456",` + expected + `:true}`,
		`{"totp_code":"123456","recovery_code":"abcde-23456"}`,
		`{"current_password":"synthetic example","challenge":"` + session.New() + `"}`,
		`{"current_password":""}`, `{"challenge":""}`, `{"totp_code":""}`, `{"recovery_code":""}`,
		`{"current_password":null}`, `{"challenge":false}`, `{"totp_code":123456}`, `{"recovery_code":[]}`,
		`{` + expected + `:null}`, `{` + expected + `:"true"}`, `{` + expected + `:1}`, `{` + expected + `:true,` + expected + `:true}`,
	} {
		refuse(body, 400, `"code":"invalid"`)
	}
	origin = "https://other.example.org"
	refuse(`{}`, 403, `"code":"forbidden"`)
	origin, csrf = appOrigin, session.New()
	refuse(`{}`, 403, `"code":"forbidden"`)
	csrf = g.CSRF
	for body, want := range map[string]*bool{`{}`: nil, `{` + expected + `:true}`: new(true), `{` + expected + `:false}`: new(false)} {
		*stub.intents = nil
		deletionRequest(t, s, g, origin, csrf, "POST", path, body, 202, `{"status":"confirmation_pending"}`)
		b.take(t, DeletionConfirmation, g.Account.Email)
		if got := (*stub.intents)[0].ExpectedEmailConfirmationRequired; !reflect.DeepEqual(got, want) {
			t.Fatal("expectation", body)
		}
	}
}

func TestRecentDeletionHTTP(t *testing.T) {
	t.Parallel()
	const path = "/v1/accounts/current/deletion"
	const agreed = `{"expected_email_confirmation_required":true}`
	for _, organization := range []bool{false, true} {
		t.Run("organization="+strconv.FormatBool(organization), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, pool, g, b := recentSetup(t, organization, nil)
			post := func(s *Service, body string, status int, want string) {
				t.Helper()
				deletionRequest(t, s, g, appOrigin, g.CSRF, "POST", path, body, status, want)
				if status != 202 && len(b.messages) != 0 {
					t.Fatal("mail after refusal")
				}
			}
			post(s, `{"expected_email_confirmation_required":false}`, 409, `"code":"conflict"`)
			post(silent(s), agreed, 409, `"code":"conflict"`)
			post(silent(s), `{}`, 400, `"code":"invalid"`)
			now := s.cfg.Clock.(*clock)
			start := now.now
			now.now = start.Add(10*time.Minute + time.Microsecond)
			post(s, `{}`, 403, `"code":"fresh_authentication_required"`)
			now.now = g.ExpiresAt
			post(s, `{}`, 401, `"code":"unauthorized"`)
			now.now = start
			checkDeletionState(t, s, g, true, false)
			var link Message
			for _, body := range []string{`{}`, agreed} {
				post(s, body, 202, `{"status":"confirmation_pending"}`)
				link = b.take(t, DeletionConfirmation, factorEmail)
				checkUntouched(t, s, pool, g)
			}
			deletionRequest(t, s, g, appOrigin, g.CSRF, "DELETE", path, "", 204, "")
			expectError(t, s.ConfirmAccountDeletion(ctx, link.Token), ErrInvalid)
			post(s, `{}`, 202, `{"status":"confirmation_pending"}`)
			link = b.take(t, DeletionConfirmation, factorEmail)
			deletionRequest(t, s, Grant{}, appOrigin, g.CSRF, "POST", "/v1/account-deletions/confirm", `{"token":"`+link.Token+`"}`, 202, `{"status":"accepted"}`)
			post(s, `{}`, 401, `"code":"unauthorized"`)
		})
	}
}

type methodStore struct {
	Store
	hash     [32]byte
	account  Account
	snapshot MethodSnapshot
}

func (m methodStore) Active(_ context.Context, h [32]byte, _ time.Time) (Credential, [32]byte, error) {
	if h != m.hash {
		return Credential{}, [32]byte{}, ErrUnauthorized
	}
	return Credential{Account: m.account}, [32]byte{}, nil
}

func (m methodStore) SignInSnapshot(_ context.Context, id uuid.UUID, h [32]byte, _ Clock, _ FirstFactors, limit int32, after []byte) (MethodSnapshot, error) {
	if id != m.account.ID || h != m.hash || limit != 64 || len(after) != 0 {
		return MethodSnapshot{}, ErrInvalid
	}
	return m.snapshot, nil
}

func TestMethodsHTTP(t *testing.T) {
	t.Parallel()
	token := session.New()
	hash, _ := session.Digest(token)
	m := methodStore{hash: hash, account: Account{uuid.New(), "private@example.org"}}
	cfg := config(m)
	admit := false
	cfg.Admit = func(context.Context, Account) bool { return admit }
	cfg.Allow = func(context.Context, string) bool { t.Fatal("unexpected limit check"); return false }
	handler := func() http.Handler {
		t.Helper()
		cfg.Store = m
		s, err := New(cfg)
		must(t, err)
		h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
		must(t, err)
		return h
	}
	h := handler()
	request := func(method, path, cookie string, status int) string {
		t.Helper()
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Origin", "https://other.example.org")
		r.Header.Set("Authorization", "Bearer "+session.New())
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: cookie})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Set-Cookie") != "" || w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatal(path, w.Code)
		}
		if status == 405 && w.Header().Get("Allow") != "GET" {
			t.Fatal("wrong allowed methods")
		}
		return strings.TrimSpace(w.Body.String())
	}
	const public = "/v1/sign-in-methods"
	const private = "/v1/accounts/current/sign-in-methods"
	for _, path := range []string{public, private} {
		request("POST", path, token, 405)
	}
	for _, cookie := range []string{"", token, session.New()} {
		if request("GET", public, cookie, 200) != `{"email_sign_in":false,"passkey":false,"password":true,"password_reset":false,"providers":[],"signup":true,"signup_mode":"open"}` {
			t.Fatal("public projection")
		}
	}
	request("GET", private, "", 401)
	request("GET", private, session.New(), 401)
	request("GET", private, token, 403)
	admit = true
	for _, query := range []string{"limit=0", "limit=65", "limit=-1", "limit=x", "limit=", "limit=2&limit=1", "cursor=", "cursor=x", "cursor=x&cursor=y"} {
		request("GET", private+"?"+query, token, 400)
	}
	if request("GET", private, token, 200) != `{"identities":{"items":[],"next_cursor":""},"password_set":false,"recovery_codes_remaining":0,"totp_enabled":false}` {
		t.Fatal("empty projection")
	}
	m.snapshot = MethodSnapshot{PasswordSet: true, TOTPEnabled: true, RecoveryCodesRemaining: 12, OtherMethod: true, Links: []IdentityLink{{Identity: Identity{"private", " exact "}, LinkedAt: cfg.Clock.Now()}}}
	h = handler()
	if request("GET", private, token, 200) != `{"identities":{"items":[{"email":null,"linked_at":"2030-01-01T00:00:00Z","provider":null,"removable":false,"subject":" exact "}],"next_cursor":""},"password_set":true,"recovery_codes_remaining":12,"totp_enabled":true}` {
		t.Fatal("private projection")
	}
}

func TestSignInSwitches(t *testing.T) {
	t.Parallel()
	cfg := config(NewPostgres(nil))
	cfg.Allow = func(context.Context, string) bool { return false }
	base, err := New(cfg)
	must(t, err)
	_, err = base.WithSignInPolicy(SignInPolicy{DisablePasswordLogin: true})
	expectError(t, err, ErrInvalid)
	keys, err := base.WithPasskeys(rpConfig())
	must(t, err)
	for name, policy := range map[string]SignInPolicy{"default": {}, "closed": {DisableSignup: true}, "key": {DisablePasswordLogin: true}, "both": {DisablePasswordLogin: true, DisableSignup: true}} {
		t.Run(name, func(t *testing.T) {
			s, err := keys.WithSignInPolicy(policy)
			must(t, err)
			methods := s.SignInMethods()
			wantMode := SignupOpen
			if policy.DisableSignup {
				wantMode = SignupClosed
			}
			if methods.SignupMode != wantMode {
				t.Fatal("signup mode")
			}
			if !methods.Passkey || methods.Password == policy.DisablePasswordLogin || methods.Signup == policy.DisableSignup || !keys.SignInMethods().Password || !keys.SignInMethods().Signup {
				t.Fatal("policy")
			}
			h, err := s.Handler(rpOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			for _, path := range []string{"/v1/accounts", "/v1/sessions"} {
				want, status := ErrLimited, 429
				if policy.DisablePasswordLogin || path == "/v1/accounts" && policy.DisableSignup {
					want, status = ErrForbidden, 403
				}
				fn := s.Login
				if path == "/v1/accounts" {
					fn = s.Signup
				}
				g, err := fn(t.Context(), factorEmail, factorPassword)
				expectError(t, err, want)
				if g.Token != "" {
					t.Fatal("unexpected grant")
				}
				r := httptest.NewRequest("POST", path, strings.NewReader(`{"email":"user@example.org","password":"example password"}`))
				r.Header.Set("Origin", rpOrigin)
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != status || w.Header().Get("Set-Cookie") != "" {
					t.Fatal(path, w.Code)
				}
			}
		})
	}
}

func TestHTTPRouteGuards(t *testing.T) {
	ctx := t.Context()
	s, pool, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	s, err := s.WithAPIKeys(keyPolicy())
	must(t, err)
	k, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	var mail mailbox
	s, err = s.WithMail(mail.config(ctx))
	must(t, err)
	s = deleting(t, s)
	s, issuer := testProvider(t, s, appleIssuer)
	s, err = s.WithOIDCReturn("/app/resume")
	must(t, err)
	start, err := s.StartOIDC(ctx, "demo")
	must(t, err)
	issuer.prepare(t, start.URL)
	s, err = s.WithInvitations(invitationPolicy())
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	routes := h.(*adapter).routes

	// Compare every row, including tables added by future migrations.
	var query string
	must(t, pool.QueryRow(ctx, `SELECT string_agg(format(
 'SELECT %L AS name, jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)) AS data FROM public.%I r%s',
 tablename, tablename, CASE WHEN tablename='passkey_ceremonies'
 THEN ' WHERE browser_hash IS DISTINCT FROM $1::bytea' ELSE '' END),
 ' UNION ALL ') FROM pg_tables WHERE schemaname='public' `).Scan(&query))
	snapshot := func(t *testing.T, spent []byte) [32]byte {
		t.Helper()
		var rows []byte
		must(t, pool.QueryRow(ctx, "SELECT jsonb_object_agg(name,data) FROM ("+query+") AS tables", spent).Scan(&rows))
		return sha256.Sum256(rows)
	}
	const account = "/v1/accounts/current"
	const callback = "/v1/oidc/{provider}/callback"
	const registration = account + "/passkeys/registration/finish"
	const current = "/v1/sessions/current"
	const provider = `{"provider":"demo"}`
	reads := map[string]string{
		"/v1/invitations":            `"items":[]`,
		"/v1/sign-in-methods":        `"passkey":true`,
		account + "/sign-in-methods": `"totp_enabled":true`,
		current:                      g.Account.ID.String(),
		"/v1/sessions":               `"current":true`,
		account + "/api-keys":        k.Key.ID.String(),
		account + "/passkeys":        encodeID(f.id),
		account + "/deletion":        `"pending":false`,
		callback:                     "", // The sole mutating GET. TestOIDCHTTP covers its return.
	}
	bodies := map[string]string{
		"/v1/invitations":                              `{"delivery":"link","expires_at":"2031-02-01T10:00:00Z","inviter":"Alex","purpose":"Workshop","payload":{}}`,
		"/v1/invitations/accept":                       `{}`,
		account + "/password":                          `{"new_password":"changed password"}`,
		account + "/totp-enrollments/confirm":          `{"totp_code":"123456"}`,
		account + "/api-keys":                          `{"name":"demo","scope":"read"}`,
		account + "/deletion":                          `{"current_password":"synthetic example"}`,
		account + "/deletion/oidc/start":               provider,
		account + "/credential-changes/passkeys/begin": `{"operation":"remove_passkey"}`,
		account + "/credential-changes/oidc/start":     `{"provider":"demo","operation":"link_oidc"}`,
		account + "/oidc/start":                        provider,
		account + "/oidc/unlink":                       `{"provider":"demo","subject":"person"}`,
		callback:                                       "state=" + issuer.params.Get("state") + "&code=approved",
	}
	request := func(t *testing.T, method, path string, origins []string, sid, csrf, header string, want int, fragment string) {
		t.Helper()
		var spent []byte
		target := strings.NewReplacer("{provider}", "demo", "{id}", k.Key.ID.String(), "{credentialId}", encodeID(f.id)).Replace(path)
		r := httptest.NewRequest(method, target, strings.NewReader(bodies[path]))
		r.Header["Origin"] = origins
		r.Header.Set("Content-Type", "application/json")
		if path == callback {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if header != "" {
			r.Header.Set("X-CSRF-Token", header)
		}
		for name, value := range map[string]string{"__Host-sid": sid, "__Host-proof": csrf, "__Host-oidc": start.Browser} {
			if value != "" {
				r.AddCookie(&http.Cookie{Name: name, Value: value})
			}
		}
		// A finish spends its own ceremony once the Origin check succeeds.
		finish := len(origins) == 1 && origins[0] == appOrigin && strings.HasSuffix(path, "/finish")
		if strings.HasSuffix(path, "/finish") {
			var opts PasskeyOptions
			var err error
			switch path {
			case registration:
				opts, err = s.BeginRegistration(ctx, g.Token, g.CSRF, appOrigin, CredentialProof{})
			case account + "/deletion/passkeys/finish":
				opts, err = s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, appOrigin)
			case account + "/credential-changes/passkeys/finish":
				opts, err = s.BeginCredentialPasskey(ctx, g.Token, g.CSRF, appOrigin, RemovePasskey)
			case "/v1/sessions/passkeys/finish":
				opts, err = s.BeginPasskeyLogin(ctx, appOrigin)
			default:
				t.Fatal("unknown finish", path)
			}
			must(t, err)
			r.AddCookie(&http.Cookie{Name: "__Host-passkey", Value: opts.Browser})
			if finish {
				hash, _ := session.Digest(opts.Browser)
				spent = hash[:]
			}
		}
		before := snapshot(t, spent)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || !strings.Contains(w.Body.String(), fragment) {
			t.Fatalf("%s %s got %d, expected %d and %s", method, path, w.Code, want, fragment)
		}
		if finish {
			cs := w.Result().Cookies()
			if len(cs) != 1 || cs[0].Name != "__Host-passkey" || cs[0].MaxAge != -1 {
				t.Fatal("expected only ceremony clear")
			}
		} else if len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("unexpected cookie")
		}
		if snapshot(t, nil) != before || len(mail.messages) != 0 {
			t.Fatal("unexpected write or mail")
		}
	}
	for path, methods := range routes {
		for method := range methods {
			if method == "GET" {
				if _, ok := reads[path]; !ok {
					t.Fatal("unclassified GET", path)
				}
				continue
			}
			t.Run(method+path, func(t *testing.T) {
				origin := appOrigin
				if path == callback {
					origin = appleIssuer
				}
				for _, origins := range [][]string{nil, {origin, origin}, {"https://other.example.org"}} {
					request(t, method, path, origins, g.Token, g.CSRF, g.CSRF, 403, `"code":"forbidden"`)
				}
				if path == "/v1/invitations" || path == "/v1/invitations/accept" || path == "/v1/invitations/{id}" || path == current || path == "/v1/sessions/logout-all" || path == logoutOthersPath || strings.HasPrefix(path, account+"/") {
					wrong := session.New()
					for _, proof := range [][2]string{{"", g.CSRF}, {g.CSRF, ""}, {g.CSRF, wrong}, {wrong, wrong}} {
						request(t, method, path, []string{appOrigin}, g.Token, proof[0], proof[1], 403, `"code":"forbidden"`)
					}
				}
			})
		}
	}
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
	_, err = s.Login(ctx, factorEmail, factorPassword)
	if _, ok := err.(*ChallengeRequired); !ok {
		t.Fatal("missing login challenge")
	}
	for path, fragment := range reads {
		if routes[path]["GET"] == nil {
			t.Fatal("missing GET", path)
		}
		if path == callback {
			continue
		}
		t.Run("GET"+path, func(t *testing.T) {
			request(t, "GET", path, nil, g.Token, g.CSRF, "", 200, fragment)
			if path != "/v1/sign-in-methods" {
				request(t, "GET", path, nil, "", "", "", 401, `"code":"unauthorized"`)
				if path != current && path != account+"/deletion" {
					request(t, "GET", path+"?limit=0", nil, g.Token, g.CSRF, "", 400, `"code":"invalid"`)
				}
			}
		})
	}
}

type profileFixture struct {
	Store
	users   map[[32]byte]Account
	proof   [32]byte
	profile Profile
	data    []byte
}

func (f *profileFixture) Active(_ context.Context, h [32]byte, _ time.Time) (Credential, [32]byte, error) {
	a, ok := f.users[h]
	if !ok {
		return Credential{}, [32]byte{}, ErrUnauthorized
	}
	return Credential{Account: a}, f.proof, nil
}

func (f *profileFixture) ReadProfile(_ context.Context, id uuid.UUID) (Profile, error) {
	if id != f.profile.ID {
		return Profile{}, ErrUnauthorized
	}
	return f.profile, nil
}

func (f *profileFixture) ReadPicture(_ context.Context, id, v uuid.UUID) ([]byte, error) {
	if id != f.profile.ID || f.profile.PictureVersion == nil || *f.profile.PictureVersion != v {
		return nil, ErrPictureMissing
	}
	return f.data, nil
}

func (f *profileFixture) ExportProfile(ctx context.Context, id uuid.UUID) (ProfileExport, error) {
	p, err := f.ReadProfile(ctx, id)
	return ProfileExport{DisplayName: p.DisplayName, JPEG: f.data}, err
}

func (f *profileFixture) SaveDisplayName(ctx context.Context, c Credential, _ [32]byte, _ Clock, n *string) (Profile, error) {
	if c.ID != f.profile.ID {
		return Profile{}, ErrUnauthorized
	}
	f.profile.DisplayName = n
	return f.ReadProfile(ctx, c.ID)
}

func (f *profileFixture) SavePicture(ctx context.Context, c Credential, _ [32]byte, _ Clock, b []byte, v *uuid.UUID) (Profile, error) {
	if c.ID != f.profile.ID {
		return Profile{}, ErrUnauthorized
	}
	f.profile.PictureVersion = v
	f.data = b
	return f.ReadProfile(ctx, c.ID)
}

func TestProfileHTTP(t *testing.T) {
	t.Parallel()
	owner, viewer, csrf := session.New(), session.New(), session.New()
	a, _ := session.Digest(owner)
	b, _ := session.Digest(viewer)
	proof, _ := session.Digest(csrf)
	user := Account{uuid.New(), "owner@example.org"}
	f := &profileFixture{users: map[[32]byte]Account{a: user, b: {uuid.New(), "viewer@example.org"}}, proof: proof, profile: Profile{Account: user}}
	cfg := config(f)
	admit, visible := true, true
	cfg.Admit = func(context.Context, Account) bool { return admit }
	base, err := New(cfg)
	must(t, err)
	h, err := base.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	const path = "/v1/accounts/current/profile"
	const upload = path + "/picture"
	origin, header, tag := appOrigin, csrf, ""
	request := func(token, method, url string, data []byte, status int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, url, bytes.NewReader(data))
		req.Header.Set("Origin", origin)
		req.Header.Set("X-CSRF-Token", header)
		req.Header.Set("Content-Type", "application/json")
		if url == upload {
			req.Header.Set("Content-Type", "image/png")
			req.ContentLength = -1
		}
		if tag != "" {
			req.Header.Set("If-None-Match", tag)
		}
		req.AddCookie(&http.Cookie{Name: "__Host-sid", Value: token})
		req.AddCookie(&http.Cookie{Name: "__Host-proof", Value: csrf})
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s %s got %d want %d", method, url, res.Code, status)
		}
		if status == 304 || status == 200 && strings.Contains(url, "/pictures/") {
			if res.Header().Get("Vary") != "Cookie" || res.Header().Get("Cache-Control") != "private, no-cache" || res.Header().Get("ETag") != "\""+f.profile.PictureVersion.String()+"\"" || res.Header().Get("X-Content-Type-Options") != "nosniff" {
				t.Fatal("picture headers")
			}
		} else if res.Header().Get("Cache-Control") != "no-store" || res.Header().Get("ETag") != "" {
			t.Fatal("cacheable profile or failure")
		}
		return res
	}
	request(owner, "GET", path, nil, 404)
	s, err := base.WithProfiles(func(ctx context.Context, v Account, target uuid.UUID) bool {
		return visible && selfOnly(ctx, v, target)
	})
	must(t, err)
	h, err = s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	request("", "GET", path, nil, 401)
	first := request(owner, "GET", path, nil, 200)
	if !strings.Contains(first.Body.String(), `"display_name":null`) || !strings.Contains(first.Body.String(), `"picture_version":null`) {
		t.Fatal("missing null fields")
	}
	for _, bad := range []string{"{}", `{"first_name":"Ada"}`, `{"first_name":false}`, `{"LAST_NAME":null}`, `{"last_name":null,"last_name":"a"}`, `{"display_name":null,"display_name":"a"}`, `{"display_name":"\t "}`, `{"display_name":"\ud800"}`, "{\"display_name\":\"\xff\"}"} {
		request(owner, "PUT", path, []byte(bad), 400)
	}
	request(owner, "PUT", path, []byte(`{"display_name":" Ada "}`), 200)
	request(owner, "PUT", path, []byte(`{"display_name":null}`), 200)
	if f.profile.DisplayName != nil {
		t.Fatal("clear")
	}
	request(owner, "PUT", path, []byte(`{"display_name":" Ada "}`), 200)
	photo := testPNG(t)
	origin = "https://other.example.org"
	request(owner, "PUT", upload, photo, 403)
	origin = appOrigin
	header = "wrong"
	request(owner, "PUT", upload, photo, 403)
	header = csrf
	request("", "PUT", upload, photo, 401)
	request(owner, "PUT", upload, make([]byte, maxUpload+1), 413)
	request(owner, "PUT", upload, photo, 200)
	url := func() string {
		return "/v1/accounts/" + user.ID.String() + "/pictures/" + f.profile.PictureVersion.String()
	}
	old := url()
	request(owner, "PUT", upload, []byte("broken"), 400)
	res := request(owner, "GET", old, nil, 200)
	tag = res.Header().Get("ETag")
	exported, err := s.ExportProfile(t.Context(), user.ID)
	must(t, err)
	if *exported.DisplayName != "Ada" || !bytes.Equal(exported.JPEG, res.Body.Bytes()) || res.Header().Get("Content-Type") != "image/jpeg" || res.Header().Get("Content-Disposition") != "" {
		t.Fatal("export or JPEG")
	}
	if request(owner, "GET", old, nil, 304).Body.Len() != 0 {
		t.Fatal("304 body")
	}
	request(viewer, "GET", old, nil, 404)
	visible = false
	request(owner, "GET", old, nil, 404)
	visible = true
	admit = false
	request(owner, "GET", old, nil, 403)
	admit = true
	request(owner, "PUT", upload, photo, 200)
	request(owner, "GET", old, nil, 404)
	current := url()
	tag = request(owner, "GET", current, nil, 200).Header().Get("ETag")
	request(owner, "DELETE", upload, nil, 200)
	request(owner, "GET", current, nil, 404)
	delete(f.users, a)
	request(owner, "GET", current, nil, 401)
}

// Exercise the browser contract independently of the PostgreSQL implementation.
type singleReturnStore struct {
	ProfileStore
	OIDCReturnStore
	trip    OIDCReturn
	created bool
}

func (s *singleReturnStore) SaveReturn(_ context.Context, r OIDCReturn, _ Credential, _ Clock, _ CredentialOperation, _ Authorization) error {
	s.trip = r
	return nil
}

func (s *singleReturnStore) ClaimReturn(_ context.Context, id string, state, browser [32]byte, now time.Time) (OIDCReturn, error) {
	a := s.trip.Attempt
	if s.trip.Phase != "pending" || a.Provider != id || a.State != state || a.Browser != browser || !now.Before(a.ExpiresAt) {
		return OIDCReturn{}, ErrUnauthorized
	}
	s.trip.Phase = "verifying"
	return s.trip, nil
}

func (s *singleReturnStore) FinishReturn(_ context.Context, r OIDCReturn, _ time.Time) error {
	if s.trip.Phase != "verifying" {
		return ErrUnauthorized
	}
	s.trip = r
	return nil
}

func (s *singleReturnStore) FindReturn(_ context.Context, id uuid.UUID, b [32]byte, _ time.Time) (OIDCReturn, error) {
	if id != s.trip.ID || b != s.trip.Attempt.Browser {
		return OIDCReturn{}, ErrUnauthorized
	}
	return s.trip, nil
}

func (s *singleReturnStore) TakeReturn(_ context.Context, r OIDCReturn, _ time.Time) error {
	if s.trip.ID != r.ID {
		return ErrUnauthorized
	}
	s.trip = OIDCReturn{}
	return nil
}

func (s *singleReturnStore) Owner(context.Context, Identity) (Credential, error) {
	return Credential{}, ErrUnauthorized
}

func (s *singleReturnStore) CreateIdentity(_ context.Context, c Credential, i Identity, email string, _ Session) error {
	if i.Subject != "person" || c.Email != email || email != "New@example.org" {
		return ErrInvalid
	}
	s.created = true
	return nil
}

func (s *singleReturnStore) CreateIdentityWithProfile(ctx context.Context, c Credential, i Identity, email string, session Session, name *string) error {
	if name != nil {
		return ErrInvalid
	}
	return s.CreateIdentity(ctx, c, i, email, session)
}

func TestOIDCReturnHTTP(t *testing.T) {
	for _, issuer := range []string{"https://accounts.google.com", appleIssuer} {
		t.Run(issuer, func(t *testing.T) {
			store := new(singleReturnStore)
			base, err := New(config(store))
			base.cfg.Admit = func(ctx context.Context, _ Account) bool { v, p := ProviderEmailVerified(ctx); return v && p }
			must(t, err)
			_, err = base.WithOIDCReturn("/app/resume")
			expectError(t, err, ErrInvalid)
			direct, f := testProvider(t, base, issuer)
			legacy := *direct
			legacy.cfg.Store = struct{ OIDCStore }{store}
			_, err = legacy.WithOIDCReturn("/app/resume")
			expectError(t, err, ErrInvalid)
			for _, bad := range []string{"", "relative", "//example.org", "https://user@example.org", "/a?b", "/a#b", "/a\\b", "/%2f", "/a/../b", "/a//b", "/mount/v1/oidc/demo/callback"} {
				_, err = direct.WithOIDCReturn(bad)
				expectError(t, err, ErrInvalid)
			}
			const landing = "/app/resume"
			const results = "/v1/oidc/results"
			const start = "/v1/sessions/oidc/start"
			const input = `{"provider":"demo","redirect":true}`
			h, err := direct.Handler(appOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			var proof *http.Cookie
			call := func(method, target, body string, want int) *httptest.ResponseRecorder {
				t.Helper()
				r := httptest.NewRequest(method, appOrigin+target, strings.NewReader(body))
				r.Header.Set("Content-Type", "application/json")
				r.Header.Set("Origin", appOrigin)
				if method == "POST" && strings.HasSuffix(target, "callback") {
					r.Header.Set("Origin", issuer)
					r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				}
				if proof != nil {
					r.AddCookie(proof)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != want || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("expected %d got %d", want, w.Code)
				}
				return w
			}
			call("POST", results, "{}", 404)
			call("POST", start, input, 400)
			s, err := direct.WithOIDCReturn(landing)
			must(t, err)
			s, err = s.WithProfiles(selfOnly)
			must(t, err)
			h, err = s.Handler(appOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			call("GET", results, "", 405)
			call("POST", results, "{}", 400)
			call("POST", start, `{"provider":"demo","redirect":"true"}`, 400)
			for _, tc := range []struct {
				query  string
				status int
				code   string
			}{
				{"error=access_denied&error_description=private", 403, "oidc_refused"},
				{"error=server_error", 502, "oidc_failed"},
				{"code=bad", 502, "oidc_failed"},
				{"code=approved", 200, ""},
			} {
				w := call("POST", start, input, 200)
				var v api.Authorization
				must(t, json.Unmarshal(w.Body.Bytes(), &v))
				if v.AttemptId == nil || v.AttemptId.Version() != 7 {
					t.Fatal("missing attempt")
				}
				proof = w.Result().Cookies()[0]
				mode := http.SameSiteLaxMode
				if issuer == appleIssuer {
					mode = http.SameSiteNoneMode
				}
				checkCookie(t, proof, "__Host-oidc", mode, 5*time.Minute, s.cfg.Clock.Now(), true, true)
				f.prepare(t, v.AuthorizationUrl)
				data := "state=" + f.params.Get("state") + "&" + tc.query
				const callback = "/v1/oidc/demo/callback"
				if issuer == appleIssuer {
					w = call("POST", callback, data, 303)
				} else {
					w = call("GET", callback+"?"+data, "", 303)
				}
				if w.Header().Get("Location") != landing || w.Header().Get("Referrer-Policy") != "no-referrer" || w.Body.Len() != 0 || len(w.Header().Values("Set-Cookie")) != 0 || store.created {
					t.Fatal("unexpected callback effect")
				}
				next, err := w.Result().Location()
				must(t, err)
				get := httptest.NewRequest("GET", appOrigin+next.String(), nil)
				page := httptest.NewRecorder()
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == "GET" && r.URL.Path == landing && r.URL.RawQuery == "" {
						w.WriteHeader(200)
						return
					}
					w.WriteHeader(404)
				}).ServeHTTP(page, get)
				if page.Code != 200 {
					t.Fatal("unexpected navigation")
				}
				body := `{"attempt_id":"` + v.AttemptId.String() + `"}`
				original := s.oidc.providers["demo"].ClientID
				s.oidc.providers["demo"].ClientID = "different"
				call("POST", results, body, 410)
				s.oidc.providers["demo"].ClientID = original
				w = call("POST", results, body, tc.status)
				if tc.status == 200 {
					if !store.created || len(w.Result().Cookies()) != 2 {
						t.Fatal("missing session")
					}
				} else if !strings.Contains(w.Body.String(), tc.code) || strings.Contains(w.Body.String(), "private") || len(w.Result().Cookies()) != 0 {
					t.Fatal("unexpected provider problem")
				}
				call("POST", results, body, 410)
			}
		})
	}
}

func TestOIDCReturnTabs(t *testing.T) {
	base, err := New(config(NewPostgres(database(t))))
	must(t, err)
	s, _ := testProvider(t, base, "https://accounts.google.com")
	other, _ := namedProvider(t, base, "https://id.example.org/realms/work", "work")
	s.oidc.providers["work"] = other.oidc.providers["work"]
	s, err = s.WithOIDCReturn("/app/resume")
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	jar, err := cookiejar.New(nil)
	must(t, err)
	call := func(method, path, body string, want int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, appOrigin+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", appOrigin)
		for _, c := range jar.Cookies(req.URL) {
			req.AddCookie(c)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("expected %d got %d", want, w.Code)
		}
		jar.SetCookies(req.URL, w.Result().Cookies())
		return w
	}
	start := func(id string) (string, string) {
		t.Helper()
		w := call("POST", "/v1/sessions/oidc/start", `{"redirect":true,"provider":"`+id+`"}`, 200)
		var v api.Authorization
		must(t, json.Unmarshal(w.Body.Bytes(), &v))
		u, err := url.Parse(v.AuthorizationUrl)
		must(t, err)
		return "/v1/oidc/" + id + "/callback?error=access_denied&state=" + u.Query().Get("state"), `{"attempt_id":"` + v.AttemptId.String() + `"}`
	}
	older, first := start("demo")
	newer, second := start("work")
	if first == second {
		t.Fatal("tabs share an attempt ID")
	}
	call("GET", older, "", 401)
	call("GET", newer, "", 303)
	call("GET", older, "", 401)
	const results = "/v1/oidc/results"
	call("POST", results, first, 410)
	call("POST", results, second, 403)
	call("POST", results, second, 410)
}

func checkServingOIDC(t *testing.T, base *Service, g Grant) {
	t.Helper()
	s, f := testProvider(t, base, "https://accounts.google.com")
	s, err := s.WithOIDCReturn("/resume")
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	for _, mode := range []string{"direct", "redirect"} {
		t.Run(mode, func(t *testing.T) {
			run := func(path string, want int) *httptest.ResponseRecorder {
				t.Helper()
				var browser *http.Cookie
				call := func(method, target, body string, status int) *httptest.ResponseRecorder {
					t.Helper()
					r := httptest.NewRequest(method, appOrigin+target, strings.NewReader(body))
					r.Header.Set("Content-Type", "application/json")
					r.Header.Set("Origin", appOrigin)
					if path == "/v1/accounts/current/oidc/start" {
						r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: g.Token})
						r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
						r.Header.Set("X-CSRF-Token", g.CSRF)
					}
					if browser != nil {
						r.AddCookie(browser)
					}
					w := httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != status {
						t.Fatalf("%s expected %d got %d", r.URL.Path, status, w.Code)
					}
					return w
				}
				input := `{"provider":"demo"}`
				if mode == "redirect" {
					input = `{"provider":"demo","redirect":true}`
				}
				w := call("POST", path, input, 200)
				var a api.Authorization
				must(t, json.Unmarshal(w.Body.Bytes(), &a))
				browser = w.Result().Cookies()[0]
				f.prepare(t, a.AuthorizationUrl)
				callback := "/v1/oidc/demo/callback?code=approved&state=" + f.params.Get("state")
				if mode == "direct" {
					return call("GET", callback, "", want)
				}
				call("GET", callback, "", 303)
				return call("POST", "/v1/oidc/results", `{"attempt_id":"`+a.AttemptId.String()+`"}`, want)
			}
			run("/v1/accounts/current/oidc/start", 204)
			pending := startMobileLogin(t, s)
			w := run("/v1/sessions/oidc/start", 200)
			pending.resume(t, w.Result().Cookies())
			var account api.Account
			must(t, json.Unmarshal(w.Body.Bytes(), &account))
			if account.Id != g.Account.ID {
				t.Fatal("wrong linked account")
			}
			must(t, s.UnlinkOIDC(t.Context(), "demo", "person", g.Token, g.CSRF, CredentialProof{}))
		})
	}
}

type gatedEmailStore struct {
	Store
	MailStore
	EmailSignInStore
	entered, release chan struct{}
}

func (g gatedEmailStore) ResolveEmailSignIn(ctx context.Context, key string) (Account, error) {
	close(g.entered)
	<-g.release
	return g.EmailSignInStore.ResolveEmailSignIn(ctx, key)
}

func TestEmailSignInHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := NewPostgres(database(t))
	cfg := config(store)
	b := new(mailbox)
	base, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	s := emailService(t, base, b)
	const origin = "https://example.org"
	const path = "/v1/email-sign-ins"
	const address = `{"email":"reader@example.org"}`
	call := func(s *Service, method, url, body string, status int) *httptest.ResponseRecorder {
		t.Helper()
		h, err := s.Handler(origin, "__Host-sid", "__Host-proof")
		must(t, err)
		r := httptest.NewRequest(method, url, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", origin)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || status != 200 && w.Header().Get("Set-Cookie") != "" {
			t.Fatalf("%s %s got %d or unexpected cookie", method, url, w.Code)
		}
		return w
	}
	call(s, "POST", path, `{"email":"bad"}`, 400)
	call(s, "POST", path+"/confirm", `{"token":"bad"}`, 400)
	reference := call(base, "POST", path, address, 202)
	request := func(s *Service) {
		t.Helper()
		w := call(s, "POST", path, address, 202)
		if w.Body.Len() != 0 || reference.Body.Len() != 0 || !reflect.DeepEqual(reference.Header(), w.Header()) {
			t.Fatal("request disclosed eligibility")
		}
	}
	for _, reason := range []string{"limit", "full", "denied", "closed"} {
		local := *s
		local.cfg.Allow = func(context.Context, string) bool { return reason != "limit" }
		local.cfg.Admit = func(context.Context, Account) bool { return reason != "denied" }
		local.policy.DisableSignup = reason == "closed"
		mc := b.config(ctx)
		if reason == "full" {
			mc.Submit = func(func(context.Context)) bool { return false }
		}
		svc, err := local.WithMail(mc)
		must(t, err)
		request(svc)
		if reason == "limit" {
			call(svc, "POST", path+"/confirm", `{"token":"bad"}`, 429)
		}
	}
	if len(b.messages) != 0 {
		t.Fatal("suppressed delivery")
	}
	var codes RecoveryCodes
	for i := range 2 {
		gate := gatedEmailStore{store, store.(MailStore), store.(EmailSignInStore), make(chan struct{}), make(chan struct{})}
		done := make(chan struct{})
		mc := b.config(ctx)
		mc.Submit = func(job func(context.Context)) bool {
			go func() { job(ctx); close(done) }()
			<-gate.entered
			return true
		}
		worker, err := NewWithMail(config(gate), mc)
		must(t, err)
		enabled, err := worker.WithEmailSignIn()
		must(t, err)
		pending := startMobileLogin(t, s)
		request(enabled)
		close(gate.release)
		<-done
		link := b.take(t, EmailSignIn, factorEmail)
		body := `{"token":"` + link.Token + `"}`
		call(s, "GET", path+"/confirm", "", 405)
		if i == 0 {
			w := call(s, "POST", path+"/confirm", body, 200)
			pending.resume(t, w.Result().Cookies())
			cookies := w.Result().Cookies()
			if len(cookies) != 2 {
				t.Fatal("missing session cookies")
			}
			if !cookies[0].HttpOnly {
				cookies[0], cookies[1] = cookies[1], cookies[0]
			}
			codes = confirmForDeletion(t, s, Grant{Token: cookies[0].Value, CSRF: cookies[1].Value})
		} else {
			w := call(s, "POST", path+"/confirm", body, 202)
			var ch api.Challenge
			must(t, json.Unmarshal(w.Body.Bytes(), &ch))
			if ch.Challenge == "" || !ch.ExpiresAt.Equal(cfg.Clock.Now().Add(5*time.Minute)) {
				t.Fatal("missing challenge")
			}
			complete := call(s, "POST", "/v1/sessions/complete", `{"challenge":"`+ch.Challenge+`","recovery_code":"`+codes.Codes[0]+`"}`, 200)
			if len(complete.Result().Cookies()) != 2 {
				t.Fatal("missing cookies after factor")
			}
			pending.resume(t, complete.Result().Cookies())
			b.take(t, NewSignIn, factorEmail)
		}
		call(s, "POST", path+"/confirm", body, 400)
	}
}

func TestSessionCookies(t *testing.T) {
	ctx := t.Context()
	cfg := config(new(singleReturnStore))
	s, err := New(cfg)
	must(t, err)
	s, _ = testProvider(t, s, googleIssuer)
	g, err := s.SignInVerifiedIdentity(ctx, VerifiedIdentity{Identity: Identity{googleIssuer, "person"}, Email: "New@example.org"})
	must(t, err)
	pair := cookiePair{"__Host-session", "__Host-proof", true}
	w := httptest.NewRecorder()
	must(t, s.SetSessionCookies(w, appOrigin, pair.session, pair.csrf, g))
	pair.check(t, w.Result().Cookies(), s, false)
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable")
	}
	for _, tc := range []struct {
		origin, a, b string
		grant        Grant
	}{
		{"http://example.org", pair.session, pair.csrf, g},
		{appOrigin, "bad", pair.csrf, g},
		{appOrigin, pair.csrf, pair.csrf, g},
		{appOrigin, "__Host-oidc", pair.csrf, g},
		{appOrigin, pair.session, pair.csrf, Grant{}},
		{appOrigin, pair.session, pair.csrf, Grant{Token: g.Token}},
	} {
		w = httptest.NewRecorder()
		expectError(t, s.SetSessionCookies(w, tc.origin, tc.a, tc.b, tc.grant), ErrInvalid)
		if len(w.Header()) != 0 {
			t.Fatal("wrote headers")
		}
	}
}

func TestSessionCookiesMounted(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	cfg.IdleTimeout = 10 * time.Minute
	s, err := New(cfg)
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-session", "__Host-proof")
	must(t, err)
	h = http.StripPrefix("/auth", h)
	v := VerifiedIdentity{Identity: Identity{googleIssuer, "person"}, Email: "New@example.org"}
	for _, idle := range []bool{false, true} {
		g, err := s.SignInVerifiedIdentity(ctx, v)
		must(t, err)
		w := httptest.NewRecorder()
		must(t, s.SetSessionCookies(w, appOrigin, "__Host-session", "__Host-proof", g))
		r := httptest.NewRequest("DELETE", appOrigin+"/auth/v1/sessions/current", nil)
		r.Header.Set("Origin", appOrigin)
		r.Header.Set("X-CSRF-Token", g.CSRF)
		for _, c := range w.Result().Cookies() {
			r.AddCookie(c)
		}
		want := 204
		if idle {
			cfg.Clock.(*clock).now = cfg.Clock.Now().Add(cfg.IdleTimeout)
			want = 401
		}
		w = httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatal(w.Code)
		}
	}
}

func TestPasskeyCounterHTTP(t *testing.T) {
	s, _, g, f := passkeySetup(t)
	must(t, enrollKey(t, s, g, f))
	_, err := assertion(t, s, f, 13, 7)()
	must(t, err)
	reports := 0
	rp := rpConfig()
	rp.CounterRejected = func(context.Context, uuid.UUID, string) { reports++ }
	s, err = s.WithPasskeys(rp)
	must(t, err)
	handler, err := s.Handler(rpOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	want, err := json.Marshal(api.Problem{Status: 401, Code: "unauthorized", Detail: "Unauthorized"})
	must(t, err)
	for _, invalid := range []bool{false, true} {
		o, err := s.BeginPasskeyLogin(t.Context(), rpOrigin)
		must(t, err)
		f.badSignature = invalid
		r := httptest.NewRequest("POST", "/v1/sessions/passkeys/finish", bytes.NewReader(f.response(t, o.Options, 13, 6)))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", rpOrigin)
		r.AddCookie(&http.Cookie{Name: "__Host-passkey", Value: o.Browser})
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 401 || !bytes.Equal(bytes.TrimSpace(w.Body.Bytes()), want) || reports != 1 {
			t.Fatalf("bad signature %t: status %d, reports %d, expected generic refusal", invalid, w.Code, reports)
		}
	}
}

const (
	mobileRedirect = "my-wishes://auth/callback"
	mobileConfirm  = "/v1/mobile/authorizations"
	mobileTokens   = "/v1/mobile/tokens"
	mobileCurrent  = "/v1/sessions/current"
	mobileProfile  = "/v1/accounts/current/profile"
)

func mobileService(t *testing.T, s *Service) *Service {
	t.Helper()
	clients := map[string][]string{"phone": {mobileRedirect, "https://app.my-wishes.de/mobile/callback"}, "tablet": {mobileRedirect}}
	enabled, err := s.WithMobileClients(clients)
	must(t, err)
	clients["phone"][0] = "changed"
	delete(clients, "phone")
	return enabled
}

func mobileInput() (MobileAuthorization, string) {
	verifier := session.New()
	sum := sha256.Sum256([]byte(verifier))
	return MobileAuthorization{ClientId: "phone", RedirectUri: mobileRedirect, ResponseType: "code", State: session.New(), CodeChallengeMethod: "S256", CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:])}, verifier
}

func browserHeaders(g Grant) http.Header {
	h := http.Header{}
	h.Set("Origin", appOrigin)
	h.Set("Cookie", "__Host-sid="+g.Token+"; __Host-proof="+g.CSRF)
	h.Set("X-CSRF-Token", g.CSRF)
	return h
}

func bearerHeaders(value string) http.Header {
	return http.Header{"Authorization": {"Bearer " + value}}
}

func mobileCall(t *testing.T, s *Service, method, target string, headers http.Header, body any, status int, want string, dst any) {
	t.Helper()
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	b, err := json.Marshal(body)
	must(t, err)
	media := "application/json"
	if raw, ok := body.([]byte); ok {
		b = raw
		media = "image/png"
	}
	req := httptest.NewRequest(method, "/mounted"+target, bytes.NewReader(b))
	if headers != nil {
		req.Header = headers.Clone()
	}
	req.Header.Set("Content-Type", media)
	w := httptest.NewRecorder()
	http.StripPrefix("/mounted", h).ServeHTTP(w, req)
	if w.Code != status || w.Header().Get("Location") != "" || w.Header().Get("Set-Cookie") != "" {
		t.Fatalf("%s %s got %d want %d or unexpected redirect/cookie", method, target, w.Code, status)
	}
	if strings.HasPrefix(target, "/v1/mobile/") && (w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer") {
		t.Fatal("mobile headers")
	}
	if status >= 400 {
		var problem api.Problem
		must(t, json.Unmarshal(w.Body.Bytes(), &problem))
		if string(problem.Code) != want || problem.Detail != http.StatusText(status) {
			t.Fatalf("problem %s", problem.Code)
		}
	}
	if dst != nil {
		must(t, json.Unmarshal(w.Body.Bytes(), dst))
	}
}

func mobileCode(t *testing.T, s *Service, g Grant) api.MobileExchange {
	t.Helper()
	v, verifier := mobileInput()
	must(t, s.ValidateMobileAuthorization(v))
	return confirmMobileLogin(t, s, g, v, verifier)
}

func confirmMobileLogin(t *testing.T, s *Service, g Grant, v MobileAuthorization, verifier string) api.MobileExchange {
	t.Helper()
	var result api.MobileCallback
	mobileCall(t, s, "POST", mobileConfirm, browserHeaders(g), v, 200, "", &result)
	u, err := url.Parse(result.CallbackUrl)
	must(t, err)
	if !strings.HasPrefix(result.CallbackUrl, v.RedirectUri+"?") || len(u.Query()) != 2 || u.Query().Get("state") != v.State || len(u.Query().Get("code")) != 43 {
		t.Fatal("callback binding")
	}
	return api.MobileExchange{ClientId: v.ClientId, RedirectUri: v.RedirectUri, Code: u.Query().Get("code"), CodeVerifier: verifier}
}

func mobileIssue(t *testing.T, s *Service, g Grant) api.MobilePair {
	t.Helper()
	var pair api.MobilePair
	mobileCall(t, s, "POST", mobileTokens, nil, mobileCode(t, s, g), 200, "", &pair)
	return pair
}

type mobileLogin struct {
	service  *Service
	input    MobileAuthorization
	verifier string
}

func startMobileLogin(t *testing.T, s *Service) mobileLogin {
	t.Helper()
	enabled := mobileService(t, s)
	input, verifier := mobileInput()
	must(t, enabled.ValidateMobileAuthorization(input))
	return mobileLogin{enabled, input, verifier}
}

// Only the session cookies cross tabs. The initiating page still has the
// original request and the native client still holds the verifier.
func (p mobileLogin) resume(t *testing.T, cookies []*http.Cookie) {
	t.Helper()
	var g Grant
	for _, c := range cookies {
		switch c.Name {
		case "__Host-sid":
			g.Token = c.Value
		case "__Host-proof":
			g.CSRF = c.Value
		}
	}
	var browser, native api.Account
	mobileCall(t, p.service, "GET", mobileCurrent, browserHeaders(g), nil, 200, "", &browser)
	code := confirmMobileLogin(t, p.service, g, p.input, p.verifier)
	var pair api.MobilePair
	mobileCall(t, p.service, "POST", mobileTokens, nil, code, 200, "", &pair)
	mobileCall(t, p.service, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 200, "", &native)
	if browser.Id != native.Id {
		t.Fatal("mobile account changed")
	}
}

func TestMobileHTTP(t *testing.T) {
	base, pool, g, _ := passkeySetup(t)
	s := mobileService(t, base)
	s, err := s.WithProfiles(selfOnly)
	must(t, err)
	s, err = s.WithAPIKeys(keyPolicy())
	must(t, err)
	input, _ := mobileInput()
	browser := browserHeaders(g)
	mobileCall(t, base, "POST", mobileConfirm, browser, input, 404, "missing", nil)
	mobileCall(t, s, "POST", mobileConfirm, nil, input, 403, "forbidden", nil)
	for _, header := range []string{"Origin", "X-CSRF-Token"} {
		wrong := browser.Clone()
		wrong.Set(header, "wrong")
		mobileCall(t, s, "POST", mobileConfirm, wrong, input, 403, "forbidden", nil)
	}
	invalid := input
	invalid.CodeChallenge += "="
	mobileCall(t, s, "POST", mobileConfirm, browser, invalid, 400, "invalid", nil)
	invalid = input
	invalid.RedirectUri += "/"
	mobileCall(t, s, "POST", mobileConfirm, browser, invalid, 400, "invalid", nil)
	limited := *s
	limited.cfg.Allow = func(context.Context, string) bool { return false }
	mobileCall(t, &limited, "POST", mobileConfirm, browser, input, 429, "limited", nil)
	denied := *s
	denied.cfg.Admit = func(context.Context, Account) bool { return false }
	mobileCall(t, &denied, "POST", mobileConfirm, browser, input, 403, "forbidden", nil)
	var count int
	must(t, pool.QueryRow(t.Context(), "SELECT count(*) FROM mobile_authorizations").Scan(&count))
	if count != 0 {
		t.Fatal("code before confirmation")
	}
	code := mobileCode(t, s, g)
	wrong := code
	wrong.ClientId = "tablet"
	mobileCall(t, s, "POST", mobileTokens, nil, wrong, 400, "invalid_grant", nil)
	wrong = code
	wrong.RedirectUri = "https://app.my-wishes.de/mobile/callback"
	mobileCall(t, s, "POST", mobileTokens, nil, wrong, 400, "invalid_grant", nil)
	wrong = code
	wrong.CodeVerifier = session.New()
	mobileCall(t, s, "POST", mobileTokens, nil, wrong, 400, "invalid_grant", nil)
	wrong.CodeVerifier = "short"
	mobileCall(t, s, "POST", mobileTokens, nil, wrong, 400, "invalid", nil)
	mobileCall(t, s, "POST", mobileTokens, browser, code, 403, "forbidden", nil)
	mobileCall(t, &denied, "POST", mobileTokens, nil, code, 403, "forbidden", nil)
	var pair api.MobilePair
	mobileCall(t, s, "POST", mobileTokens, nil, code, 200, "", &pair)
	if pair.TokenType != "Bearer" || !pair.AccessExpiresAt.Equal(s.cfg.Clock.Now().Add(10*time.Minute)) || !pair.RefreshExpiresAt.Equal(g.ExpiresAt) {
		t.Fatal("deadlines")
	}
	mobileCall(t, s, "POST", mobileTokens, nil, code, 400, "invalid_grant", nil)
	access := bearerHeaders(pair.AccessToken)
	mobileCall(t, &denied, "GET", mobileCurrent, access, nil, 403, "forbidden", nil)
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 200, "", nil)
	mobileCall(t, s, "GET", "/v1/accounts/current/sign-in-methods", access, nil, 200, "", nil)
	mobileCall(t, s, "GET", mobileProfile, access, nil, 200, "", nil)
	mobileCall(t, s, "PUT", mobileProfile, access, map[string]string{"display_name": "Ada"}, 200, "", nil)
	var profile api.Profile
	mobileCall(t, s, "PUT", mobileProfile+"/picture", access, testPNG(t), 200, "", &profile)
	picture := "/v1/accounts/" + g.Account.ID.String() + "/pictures/" + profile.PictureVersion.String()
	mobileCall(t, s, "GET", picture, access, nil, 200, "", nil)
	hidden, err := s.WithProfiles(func(context.Context, Account, uuid.UUID) bool { return false })
	must(t, err)
	mobileCall(t, hidden, "GET", picture, access, nil, 404, "missing", nil)
	mobileCall(t, s, "DELETE", mobileProfile+"/picture", access, nil, 200, "", nil)
	mobileCall(t, s, "DELETE", mobileCurrent, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "GET", "/v1/accounts/current/api-keys", access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", "/v1/accounts/current/password", access, nil, 401, "unauthorized", nil)
	for _, key := range []string{"Origin", "Cookie", "X-CSRF-Token"} {
		mixed := access.Clone()
		mixed.Set(key, browser.Get(key))
		mobileCall(t, s, "GET", mobileCurrent, mixed, nil, 403, "forbidden", nil)
	}
	for _, values := range [][]string{{access.Get("Authorization"), access.Get("Authorization")}, {"Basic " + pair.AccessToken}, {"Bearer " + pair.RefreshToken}, {"Bearer " + g.Token}, {"Bearer " + code.Code}} {
		mobileCall(t, s, "GET", mobileCurrent, http.Header{"Authorization": values}, nil, 401, "unauthorized", nil)
	}
	key, err := s.CreateAPIKey(t.Context(), g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(key.Secret()), nil, 401, "unauthorized", nil)
	product := httptest.NewRequest("GET", "https://example.org/items", nil)
	product.Header = access
	account, id, err := s.AuthenticateMobile(product)
	must(t, err)
	if account != g.Account || id.Version() != 7 {
		t.Fatal("product identity")
	}
	refresh := api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}
	mobileCall(t, &denied, "POST", mobileTokens+"/refresh", nil, refresh, 403, "forbidden", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "tablet", RefreshToken: pair.RefreshToken}, 400, "invalid_grant", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: pair.AccessToken}, 400, "invalid_grant", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", http.Header{"Origin": {appOrigin}}, refresh, 403, "forbidden", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, map[string]string{"client_id": strings.Repeat("x", 4097)}, 413, "large", nil)
	var next api.MobilePair
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &next)
	if pair.RefreshExpiresAt != next.RefreshExpiresAt || pair.RefreshToken == next.RefreshToken || pair.AccessToken == next.AccessToken {
		t.Fatal("rotation")
	}
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(next.AccessToken), nil, 200, "", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(next.AccessToken), nil, 401, "unauthorized", nil)
	mobileCall(t, s, "GET", mobileCurrent, browser, nil, 200, "", nil)
	product.Header = bearerHeaders(next.AccessToken)
	_, _, err = s.AuthenticateMobile(product)
	expectError(t, err, ErrUnauthorized)
}

func TestMobileNameRotation(t *testing.T) {
	base, _, g, _ := passkeySetup(t)
	s, err := mobileService(t, base).WithProfiles(selfOnly)
	must(t, err)
	pair := mobileIssue(t, s, g)
	headers := bearerHeaders(pair.AccessToken)
	var profile api.Profile
	mobileCall(t, s, "PUT", mobileProfile, headers, map[string]string{"first_name": "Ada", "last_name": "Byron"}, 200, "", &profile)
	if profile.FirstName == nil || *profile.FirstName != "Ada" || profile.LastName == nil || *profile.LastName != "Byron" {
		t.Fatal("missing structured names")
	}

	// Rotate after admission but before the writer locks the session.
	r := httptest.NewRequest("PUT", mobileProfile, nil)
	r.Header = headers
	hash, ok := bearerDigest(r)
	if !ok {
		t.Fatal("invalid access digest")
	}
	ctx := context.WithValue(t.Context(), mobileWriteKey{}, mobileWrite{hash, s.cfg.IdleTimeout})
	auth := func(context.Context) (Credential, [32]byte, error) {
		m, err := s.mobileAccess(r)
		must(t, err)
		mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}, 200, "", nil)
		return m.Credential, m.SessionHash, nil
	}
	_, err = s.updateProfile(ctx, auth, ProfileUpdate{SetFirstName: true})
	expectError(t, err, ErrUnauthorized)
	mobileCall(t, s, "PUT", mobileProfile, headers, map[string]string{"first_name": "Grace"}, 401, "unauthorized", nil)
	p, err := s.Profile(t.Context(), g.Token)
	must(t, err)
	if p.FirstName == nil || *p.FirstName != "Ada" {
		t.Fatal("retired generation changed the name")
	}
}

func TestMobilePictureRotation(t *testing.T) {
	base, _, g, _ := passkeySetup(t)
	s, err := mobileService(t, base).WithProfiles(selfOnly)
	must(t, err)
	pair := mobileIssue(t, s, g)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	reader := &logoutReader{Reader: bytes.NewReader(testPNG(t)), logout: func() {
		mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}, 200, "", nil)
	}}
	req := httptest.NewRequest("PUT", mobileProfile+"/picture", reader)
	req.Header = bearerHeaders(pair.AccessToken)
	req.Header.Set("Content-Type", "image/png")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	p, err := s.Profile(t.Context(), g.Token)
	must(t, err)
	if w.Code != 401 || !strings.Contains(w.Body.String(), "unauthorized") || p.PictureVersion != nil {
		t.Fatal("retired generation wrote a picture")
	}
}

func TestMobileRegistration(t *testing.T) {
	t.Parallel()
	base, err := New(config(NewPostgres(nil)))
	must(t, err)
	for _, uri := range []string{"", "http://localhost/cb", "https://user@example.org/cb", "https://example.org/cb?", "https://example.org/cb#", "https://*.example.org/cb", "https://example.org/%2f", "https://example.org/../cb", "https://example.org:0/cb", "https://127.1/cb", "javascript://auth/cb", "my-wishes://auth//cb"} {
		if _, err := base.WithMobileClients(map[string][]string{"phone": {uri}}); !errors.Is(err, ErrInvalid) {
			t.Fatal("accepted", uri)
		}
	}
	enabled := mobileService(t, base)
	_, err = enabled.Handler("http://localhost", "sid", "proof")
	expectError(t, err, ErrInvalid)
	base.cfg.Store = struct{ Store }{base.cfg.Store}
	_, err = base.WithMobileClients(map[string][]string{"phone": {mobileRedirect}})
	expectError(t, err, ErrInvalid)
}

func TestMobileLogoutAfterAdmissionWithdrawal(t *testing.T) {
	base, _, g, _ := passkeySetup(t)
	s := mobileService(t, base)
	pair := mobileIssue(t, s, g)
	access := bearerHeaders(pair.AccessToken)
	refresh := api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}
	denied := *s
	denied.cfg.Admit = func(context.Context, Account) bool { return false }
	mobileCall(t, &denied, "GET", mobileCurrent, access, nil, 403, "forbidden", nil)
	mobileCall(t, &denied, "POST", mobileTokens+"/revoke", nil, refresh, 204, "", nil)

	// Restore admission to distinguish revocation from a policy refusal.
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
}

const logoutOthersPath = "/v1/sessions/logout-others"

type logoutFixture struct {
	*profileFixture
}

func (f logoutFixture) RevokeOtherSessions(_ context.Context, c Credential, h [32]byte, _ Clock, _ time.Duration) error {
	if a, ok := f.users[h]; !ok || a.ID != c.ID {
		return ErrUnauthorized
	}
	for hash, a := range f.users {
		if hash != h && a.ID == c.ID {
			delete(f.users, hash)
		}
	}
	return nil
}

func TestLogoutOthersHTTPContract(t *testing.T) {
	t.Parallel()
	token, csrf := session.New(), session.New()
	hash, _ := session.Digest(token)
	proof, _ := session.Digest(csrf)
	second, _ := session.Digest(session.New())
	store := logoutFixture{&profileFixture{users: map[[32]byte]Account{hash: {}, second: {}}, proof: proof}}
	cfg := config(store)
	admit := true
	cfg.Admit = func(context.Context, Account) bool { return admit }
	s, err := New(cfg)
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	request := func(method, body, sid, origin, header string, status int, code api.ProblemCode) {
		t.Helper()
		r := httptest.NewRequest(method, logoutOthersPath, strings.NewReader(body))
		r.Header.Set("Origin", origin)
		if header != "" {
			r.Header.Set("X-CSRF-Token", header)
		}
		if sid != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: sid})
		}
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: csrf})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "private, no-store" || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatalf("unexpected response for %s, got %d want %d", method, w.Code, status)
		}
		if status == 204 {
			if w.Body.Len() != 0 || len(store.users) != 1 {
				t.Fatal("expected empty success and one session")
			}
			return
		}
		var problem api.Problem
		must(t, json.Unmarshal(w.Body.Bytes(), &problem))
		if problem.Code != code || len(store.users) != 2 {
			t.Fatalf("unexpected refusal %s or session change", problem.Code)
		}
		if status == 405 && w.Header().Get("Allow") != "POST" {
			t.Fatal("wrong Allow")
		}
	}
	request("GET", "", token, appOrigin, csrf, 405, "method")
	for _, body := range []string{"{}", `{"exclude_id":"00000000-0000-0000-0000-000000000001"}`} {
		request("POST", body, token, appOrigin, csrf, 400, "invalid")
	}
	request("POST", "", "", appOrigin, csrf, 401, "unauthorized")
	request("POST", "", token, "https://other.example.org", csrf, 403, "forbidden")
	request("POST", "", token, appOrigin, "", 403, "forbidden")
	request("POST", "", token, appOrigin, "bad", 403, "forbidden")
	admit = false
	request("POST", "", token, appOrigin, csrf, 403, "forbidden")
	admit = true
	for range 2 {
		request("POST", "", token, appOrigin, csrf, 204, "")
	}
}

func TestSessionManagementHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	cfg.IdleTimeout = 10 * time.Minute
	s, err := New(cfg)
	must(t, err)
	s, err = s.WithAPIKeys(keyPolicy())
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	key, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	second, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	other, err := s.Signup(ctx, "other@example.org", factorPassword)
	must(t, err)
	s = mobileService(t, s)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	const path = "/v1/sessions"
	const logout = path + "/logout-all"
	request := func(method, url, token, origin, csrf string, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, url, nil)
		if token == "" {
			r.Header.Set("Authorization", "Bearer "+key.Secret())
		}
		r.Header.Set("Origin", origin)
		r.Header.Set("X-CSRF-Token", csrf)
		if token != "" {
			r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: token})
		}
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status || w.Header().Get("Cache-Control") != "private, no-store" {
			t.Fatalf("%s got %d want %d", url, w.Code, status)
		}
		return w
	}
	request("GET", path, "", "", "", 401)
	request("POST", logout, "", appOrigin, g.CSRF, 401)
	request("POST", logout, g.Token, "https://other.example.org", g.CSRF, 403)
	request("POST", logout, g.Token, appOrigin, "bad", 403)
	for _, q := range []string{"limit=0", "limit=65", "cursor=bad", "limit=1&limit=2"} {
		request("GET", path+"?"+q, g.Token, "", "", 400)
	}
	var page SessionPage
	first := request("GET", path+"?limit=1", g.Token, "", "", 200)
	must(t, json.Unmarshal(first.Body.Bytes(), &page))
	if len(page.Items) != 1 || page.NextCursor == "" || !page.Items[0].CreatedAt.Equal(page.Items[0].LastUsedAt) {
		t.Fatal("first page")
	}
	next := path + "?cursor=" + page.NextCursor
	request("GET", next, other.Token, "", "", 400)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(time.Minute)
	_, err = s.Current(ctx, second.Token)
	must(t, err)
	var rest SessionPage
	must(t, json.Unmarshal(request("GET", next, g.Token, "", "", 200).Body.Bytes(), &rest))
	if len(rest.Items) != 1 || rest.NextCursor != "" || rest.Items[0].Current == page.Items[0].Current {
		t.Fatal("unstable session page")
	}
	pair := mobileIssue(t, s, g)
	pending := mobileCode(t, s, g)
	access := bearerHeaders(pair.AccessToken)
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 200, "", nil)
	mobileCall(t, s, "GET", path, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", logout, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", logoutOthersPath, access, nil, 401, "unauthorized", nil)
	request("POST", logoutOthersPath, "", appOrigin, g.CSRF, 401)
	revokedCode := mobileCode(t, s, second)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(10 * time.Second)
	for range 2 {
		w := request("POST", logoutOthersPath, g.Token, appOrigin, g.CSRF, 204)
		if w.Body.Len() != 0 || len(w.Header().Values("Set-Cookie")) != 0 {
			t.Fatal("unexpected body or cookie")
		}
	}
	var remaining SessionPage
	must(t, json.Unmarshal(request("GET", path, g.Token, "", "", 200).Body.Bytes(), &remaining))
	if len(remaining.Items) != 1 || !remaining.Items[0].Current || remaining.NextCursor != "" {
		t.Fatal("expected only caller")
	}
	if !remaining.Items[0].LastUsedAt.Before(cfg.Clock.Now()) {
		t.Fatal("logout extended the caller's idle deadline")
	}
	request("GET", path, second.Token, "", "", 401)
	request("GET", path, other.Token, "", "", 200)
	_, err = s.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	must(t, err)
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}, 400, "invalid_grant", nil)
	mobileCall(t, s, "POST", mobileTokens, nil, revokedCode, 400, "invalid_grant", nil)
	mobileCall(t, s, "POST", mobileTokens, nil, pending, 200, "", &pair)
	access = bearerHeaders(pair.AccessToken)
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 200, "", nil)
	pending = mobileCode(t, s, g)
	second, err = s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	cleared := request("POST", logout, g.Token, appOrigin, g.CSRF, 204)
	if len(cleared.Header().Values("Set-Cookie")) != 2 {
		t.Fatal("missing cookies")
	}
	for _, v := range cleared.Header().Values("Set-Cookie") {
		if !strings.Contains(v, "Max-Age=0") {
			t.Fatal("cookie retained")
		}
	}
	for _, token := range []string{g.Token, second.Token} {
		request("GET", path, token, "", "", 401)
	}
	mobileCall(t, s, "GET", mobileCurrent, access, nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}, 400, "invalid_grant", nil)
	mobileCall(t, s, "POST", mobileTokens, nil, pending, 400, "invalid_grant", nil)
	request("GET", path, other.Token, "", "", 200)
	_, err = s.VerifyAPIKey(ctx, key.Secret(), "mcp", "read")
	must(t, err)
}

func TestProfileNamesHTTP(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, err := New(config(NewPostgres(database(t))))
	must(t, err)
	s, err = s.WithProfiles(selfOnly)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	put := func(body string, status int) api.Profile {
		t.Helper()
		r := httptest.NewRequest("PUT", "/v1/accounts/current/profile", strings.NewReader(body))
		r.Header.Set("Origin", appOrigin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-CSRF-Token", g.CSRF)
		r.AddCookie(&http.Cookie{Name: "__Host-sid", Value: g.Token})
		r.AddCookie(&http.Cookie{Name: "__Host-proof", Value: g.CSRF})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("profile status %d want %d", w.Code, status)
		}
		var result api.Profile
		if status == 200 {
			must(t, json.Unmarshal(w.Body.Bytes(), &result))
		}
		return result
	}
	edge := put(`{"first_name":"-Ada","last_name":"Byron-"}`, 200)
	if *edge.FirstName != "-Ada" || *edge.LastName != "Byron-" {
		t.Fatal("lost boundary hyphens")
	}
	put(`{"first_name":" Ada ","last_name":"Lovelace"}`, 200)
	for _, bad := range []string{`{"first_name":"lost","last_name":" "}`, `{"first_name":true}`, `{"last_name":[]}`, `{"first_name":null,"first_name":"A"}`, `{"display_name":null,"Name":"ignored"}`} {
		put(bad, 400)
	}
	p := put(`{"display_name":"Countess"}`, 200)
	if *p.FirstName != "Ada" || *p.LastName != "Lovelace" || *p.DisplayName != "Countess" {
		t.Fatal("old client lost fields")
	}
	put(`{"display_name":null,"last_name":" Byron "}`, 200)
	profile, err := s.Profile(ctx, g.Token)
	must(t, err)
	if profile.Label() != "Ada Byron" {
		t.Fatal("structured fallback")
	}
	put(`{"first_name":null}`, 200)
	export, err := s.ExportProfile(ctx, g.Account.ID)
	must(t, err)
	if export.FirstName != nil || export.DisplayName != nil || *export.LastName != "Byron" {
		t.Fatal("wrong export")
	}
}

func TestMobileFreshSignIn(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	cfg.FreshAuthMaxAge = time.Minute
	base, err := New(cfg)
	must(t, err)
	s := mobileService(t, base)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	c := cfg.Clock.(*clock)
	c.now = c.now.Add(time.Minute)
	grant := mobileCode(t, s, g)
	c.now = c.now.Add(time.Microsecond)
	mobileCall(t, s, "POST", mobileTokens, nil, grant, 200, "", nil)
	input, _ := mobileInput()
	wrong := g
	wrong.CSRF = session.New()
	mobileCall(t, s, "POST", mobileConfirm, browserHeaders(wrong), input, 403, "forbidden", nil)
	for _, stmt := range []string{"SELECT 1", "UPDATE credential_authorizations SET expires_at=$1", "UPDATE credential_authorizations SET created_at=$1::timestamptz + interval '1 second', expires_at=$1::timestamptz + interval '1 minute'", "DELETE FROM credential_authorizations"} {
		var args []any
		if strings.Contains(stmt, "$1") {
			args = []any{c.now}
		}
		_, err = pool.Exec(ctx, stmt, args...)
		must(t, err)
		var callback api.MobileCallback
		mobileCall(t, s, "POST", mobileConfirm, browserHeaders(g), input, 403, "fresh_authentication_required", &callback)
		var anyCode bool
		must(t, pool.QueryRow(ctx, "SELECT EXISTS(TABLE mobile_authorizations)").Scan(&anyCode))
		if callback.CallbackUrl != "" || anyCode {
			t.Fatal("issued code without proof")
		}
	}
	g, err = s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	mobileCode(t, s, g)
}

func TestLegacySessionManagement(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := NewPostgres(database(t))
	legacy := struct {
		Store
		SessionManagementStore
	}{store, store.(SessionManagementStore)}
	s, err := New(config(legacy))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	expectError(t, s.LogoutOthers(ctx, g.Token, g.CSRF), ErrInvalid)
	page, err := s.ListSessions(ctx, g.Token, 2, "")
	must(t, err)
	if len(page.Items) != 1 || !page.Items[0].Current {
		t.Fatal("missing caller")
	}
	must(t, s.LogoutAll(ctx, g.Token, g.CSRF))
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
}

func TestEmailPasskeyHTTP(t *testing.T) {
	for _, invited := range []bool{false, true} {
		t.Run(map[bool]string{true: "invited TOTP", false: "replacement"}[invited], func(t *testing.T) {
			ctx := t.Context()
			s, pool, g := invitationSetup(t)
			b := new(mailbox)
			s = verifiedEmailService(t, s, g, b)
			s, err := s.WithPasskeys(rpConfig())
			must(t, err)
			s, err = s.WithEmailPasskeyFactor()
			must(t, err)
			f := fixture(g.Account.ID)
			must(t, enrollKey(t, s, g, f))
			handler, err := s.Handler(rpOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			mobile := startMobileLogin(t, s)
			var browser, sessionToken string
			origin, csrf := rpOrigin, g.CSRF
			const settings = "/v1/accounts/current/email-passkeys/"
			const login = "/v1/email-sign-ins/passkeys/"
			media := "application/json"
			post := func(path string, data any, status int) []byte {
				t.Helper()
				raw, err := json.Marshal(data)
				must(t, err)
				req := httptest.NewRequest("POST", path, bytes.NewReader(raw))
				req.Header.Set("Content-Type", media)
				req.Header.Set("Origin", origin)
				req.Header.Set("X-CSRF-Token", csrf)
				for name, value := range map[string]string{"__Host-sid": g.Token, "__Host-proof": csrf, "__Host-passkey": browser} {
					if value != "" {
						req.AddCookie(&http.Cookie{Name: name, Value: value})
					}
				}
				w := httptest.NewRecorder()
				handler.ServeHTTP(w, req)
				if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
					t.Fatalf("%s got %d want %d", path, w.Code, status)
				}
				final := path == login+"finish" && status == 200
				resp := w.Result()
				t.Cleanup(func() { _ = resp.Body.Close() })
				cookies := 0
				for _, cookie := range resp.Cookies() {
					if cookie.Name == "__Host-passkey" {
						browser = cookie.Value
						continue
					}
					if cookie.Name == "__Host-sid" {
						sessionToken = cookie.Value
					}
					cookies++
				}
				var rows int
				must(t, pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&rows))
				if final {
					if rows != 2 || cookies != 2 || sessionToken == "" {
						t.Fatal("missing session")
					}
					b.take(t, NewSignIn, g.Account.Email)
					mobile.resume(t, resp.Cookies())
				} else if rows != 1 || cookies != 0 || len(b.messages) != 0 {
					t.Fatal("premature grant")
				}
				return w.Body.Bytes()
			}
			checkOptions := func(raw []byte) {
				t.Helper()
				var options api.EmailPasskeyRequestOptions
				must(t, json.Unmarshal(raw, &options))
				keys := options.PublicKey.AllowCredentials
				if options.PublicKey.UserVerification != "required" || len(keys) != 1 || keys[0].Type != "public-key" || keys[0].Id != encodeID(f.id) {
					t.Fatal("expected user verification with only the eligible credential")
				}
			}
			withoutHandle := f
			withoutHandle.handle = nil
			choice := api.EmailKeyChoice{CredentialId: encodeID(f.id)}
			origin = "https://other.example.org"
			post(settings+"begin", choice, 403)
			origin = rpOrigin
			csrf = ""
			post(settings+"begin", choice, 403)
			csrf = g.CSRF
			options := post(settings+"begin", choice, 200)
			checkOptions(options)
			saved := browser
			assertion := json.RawMessage(f.ceremonyResponse(t, options, 13, 1, true))
			media = "text/plain"
			post(settings+"finish", assertion, 415)
			media = "application/json"
			browser = saved
			post(settings+"finish", assertion, 401)
			options = post(settings+"begin", choice, 200)
			var codes api.EmailKeyCodes
			must(t, json.Unmarshal(post(settings+"finish", json.RawMessage(withoutHandle.ceremonyResponse(t, options, 13, 1, true)), 200), &codes))
			if codes.PasskeyCodes == nil {
				t.Fatal("no codes")
			}
			var proof string
			if invited {
				input := handLink(t, s, g, invitationInput(s))
				setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
				must(t, err)
				recovery, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
				must(t, err)
				proof = recovery.Codes[0]
				must(t, s.RequestEmailSignInInvited(ctx, g.Account.Email, input))
			} else {
				must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
			}
			link := b.take(t, EmailSignIn, g.Account.Email)
			var pending api.EmailPasskeyChallenge
			must(t, json.Unmarshal(post("/v1/email-sign-ins/confirm", map[string]string{"token": link.Token}, 202), &pending))
			if pending.NextStep != "email_passkey" || pending.TotpRequired != invited {
				t.Fatal("wrong step")
			}
			challenge := pending.Challenge
			if invited {
				post(login+"recovery/begin", api.EmailKeyRecovery{Challenge: challenge, PasskeyCode: proof}, 401)
				options = post(login+"begin", api.EmailKeyPending{Challenge: challenge}, 200)
			} else {
				f.id = []byte("replacement")
				recoverInput := api.EmailKeyRecovery{Challenge: challenge, PasskeyCode: (*codes.PasskeyCodes)[0]}
				options = post(login+"recovery/begin", recoverInput, 200)
				post(login+"recovery/begin", recoverInput, 401)
				saved = browser
				registration := api.EmailKeyRegistration{Challenge: challenge, Credential: f.response(t, options, 77, 0)}
				post(login+"recovery/finish", map[string]string{"unexpected": "field"}, 400)
				browser = saved
				post(login+"recovery/finish", registration, 401)

				must(t, s.RequestEmailSignIn(ctx, g.Account.Email))
				link = b.take(t, EmailSignIn, g.Account.Email)
				must(t, json.Unmarshal(post("/v1/email-sign-ins/confirm", map[string]string{"token": link.Token}, 202), &pending))
				challenge = pending.Challenge
				options = post(login+"recovery/begin", api.EmailKeyRecovery{Challenge: challenge, PasskeyCode: (*codes.PasskeyCodes)[1]}, 200)
				options = post(login+"recovery/finish", api.EmailKeyRegistration{Challenge: challenge, Credential: f.response(t, options, 77, 0)}, 200)
				_, err = s.passkeys.PasskeyOwner(ctx, f.id)
				expectError(t, err, ErrUnauthorized)
			}
			checkOptions(options)
			f.handle = nil
			attempt := api.EmailKeyAssertion{Challenge: challenge, Credential: f.ceremonyResponse(t, options, 13, 2, true)}
			saved = browser
			post(login+"finish", map[string]string{"unexpected": "field"}, 400)
			browser = saved
			if invited {
				attempt.RecoveryCode = &proof
			}
			post(login+"finish", attempt, 401)
			options = post(login+"begin", api.EmailKeyPending{Challenge: challenge}, 200)
			attempt.Credential = f.ceremonyResponse(t, options, 13, 2, true)
			if invited {
				attempt.RecoveryCode = nil
				post(login+"finish", attempt, 401)
				options = post(login+"begin", api.EmailKeyPending{Challenge: challenge}, 200)
				attempt.Credential = f.ceremonyResponse(t, options, 13, 3, true)
				attempt.RecoveryCode = &proof
			}
			var result api.EmailKeyGrant
			must(t, json.Unmarshal(post(login+"finish", attempt, 200), &result))
			if result.Id != g.Account.ID || (result.PasskeyCodes != nil) == invited {
				t.Fatal("wrong grant")
			}
			_, err = s.Current(ctx, sessionToken)
			must(t, err)
			if invited {
				var moved bool
				must(t, pool.QueryRow(ctx, "SELECT EXISTS(SELECT FROM invitation_flows f JOIN sessions s ON s.token_hash=f.binding_hash WHERE kind='session')").Scan(&moved))
				if !moved {
					t.Fatal("lost invitation")
				}
			} else {
				_, err = s.Current(ctx, g.Token)
				expectError(t, err, ErrUnauthorized)
				if reflect.DeepEqual(result.PasskeyCodes, codes.PasskeyCodes) {
					t.Fatal("codes unchanged")
				}
			}
		})
	}
}

func TestEmailPasskeyRouteGuards(t *testing.T) {
	t.Parallel()
	plain, err := New(config(NewPostgres(nil)))
	must(t, err)
	plain, err = plain.WithPasskeys(rpConfig())
	must(t, err)
	plain = emailService(t, plain, new(mailbox))
	enabled, err := plain.WithEmailPasskeyFactor()
	must(t, err)
	for _, tc := range []struct {
		name                       string
		service                    *Service
		method, path, origin, body string
		status                     int
	}{
		{"disabled", plain, "POST", "/v1/email-sign-ins/passkeys/begin", rpOrigin, "{}", 404},
		{"settings", enabled, "POST", "/v1/accounts/current/email-passkeys/begin", rpOrigin, `{"credential_id":"AQID"}`, 401},
		{"delete", enabled, "DELETE", "/v1/accounts/current/email-passkeys/AQID", rpOrigin, "", 401},
		{"foreign", enabled, "DELETE", "/v1/accounts/current/email-passkeys", "https://other.example.org", "", 403},
		{"method", enabled, "GET", "/v1/email-sign-ins/passkeys/begin", rpOrigin, "", 405},
		{"unknown", enabled, "POST", "/v1/email-sign-ins/passkeys/begin", rpOrigin, `{"token":"x"}`, 400},
		{"duplicate", enabled, "POST", "/v1/email-sign-ins/passkeys/finish", rpOrigin, `{"credential":{},"credential":{}}`, 400},
		{"large", enabled, "POST", "/v1/email-sign-ins/passkeys/recovery/finish", rpOrigin, strings.Repeat("x", 65537), 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, err := tc.service.Handler(rpOrigin, "__Host-sid", "__Host-proof")
			must(t, err)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Origin", tc.origin)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			var problem api.Problem
			must(t, json.Unmarshal(w.Body.Bytes(), &problem))
			if w.Code != tc.status || problem.Status != tc.status || problem.Code == "" || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal(w.Code, problem.Code)
			}
		})
	}
}
