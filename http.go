// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/ostendorf-cloud/accounts-go/internal/api"
)

type adapter struct {
	service             *Service
	origin, token, csrf string
	routes              map[string]map[string]http.HandlerFunc
}

// Handler binds the generated routes to an exact HTTPS origin and two
// distinct cookie names starting with __Host- and a nonempty suffix each.
// Reserve the hostname for trusted services on every HTTPS port.
// Mount with http.StripPrefix if needed.
func (s *Service) Handler(origin, sessionName, csrfName string) (http.Handler, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || origin != "https://"+u.Host || sessionName == csrfName {
		return nil, ErrInvalid
	}
	for _, name := range []string{sessionName, csrfName} {
		if suffix, ok := strings.CutPrefix(name, "__Host-"); !ok || suffix == "" {
			return nil, ErrInvalid
		}
		if (&http.Cookie{Name: name, Secure: true, Path: "/"}).Valid() != nil {
			return nil, ErrInvalid
		}
	}
	a := &adapter{s, origin, sessionName, csrfName, make(map[string]map[string]http.HandlerFunc)}
	return api.HandlerWithOptions(a, api.StdHTTPServerOptions{BaseRouter: a, ErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) { failure(w, ErrInvalid) }}), nil
}

// Keep generated registrations so route errors have the same JSON shape.
func (a *adapter) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	method, path, _ := strings.Cut(pattern, " ")
	if a.routes[path] == nil {
		a.routes[path] = make(map[string]http.HandlerFunc)
	}
	a.routes[path][method] = h
}

func (a *adapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	routes := a.routes[r.URL.Path]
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
	if r.Method != "GET" && (len(r.Header.Values("Origin")) != 1 || r.Header.Get("Origin") != a.origin) {
		failure(w, ErrForbidden)
		return
	}
	h(w, r)
}

func problem(w http.ResponseWriter, status int, code api.ProblemCode) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(api.Problem{Status: status, Code: code, Detail: http.StatusText(status)})
}

func failure(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrInvalid):
		problem(w, 400, "invalid")
	case errors.Is(err, ErrUnauthorized):
		problem(w, 401, "unauthorized")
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

func readBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		problem(w, 415, "media")
		return false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var large *http.MaxBytesError
	if errors.As(err, &large) {
		problem(w, 413, "large")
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

func (a *adapter) cookies(w http.ResponseWriter, g Grant) {
	for name, value := range map[string]string{a.token: g.Token, a.csrf: g.CSRF} {
		c := http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: name == a.token, SameSite: http.SameSiteStrictMode, Expires: g.ExpiresAt}
		if value == "" {
			c.MaxAge = -1
			c.Expires = time.Unix(1, 0)
		}
		http.SetCookie(w, &c)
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
	var v api.Credentials
	if !readBody(w, r, &v) {
		return
	}
	fn, status := a.service.Login, 200
	if signup {
		fn, status = a.service.Signup, 201
	}
	g, err := fn(r.Context(), v.Email, v.Password)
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
	c, err := a.service.Current(r.Context(), cookie(r, a.token))
	if err != nil {
		failure(w, err)
		return
	}
	accountJSON(w, 200, c)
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
	if !readBody(w, r, &v) {
		return
	}
	a.finish(w, a.service.ChangePassword(r.Context(), cookie(r, a.token), a.proof(r), v.CurrentPassword, v.NewPassword))
}
