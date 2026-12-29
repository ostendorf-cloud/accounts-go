// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/session"
)

var (
	mobileText = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	mobileHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	mobilePath = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

func validCallback(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 1024 || u.Scheme == "" || u.Scheme == "http" || u.User != nil || raw != u.Scheme+"://"+u.Host+u.Path || !mobilePath.MatchString(u.Path) || path.Clean(u.Path) != u.Path {
		return false
	}
	// Reserve common browser and system schemes. Private schemes use a
	// product-specific hyphenated or reverse-domain name.
	if u.Scheme != "https" && !strings.ContainsAny(u.Scheme, "-.") {
		return false
	}
	host := u.Hostname()
	// Reject abbreviated and non-decimal IPv4 spellings that browsers
	// may interpret differently from URL parsers.
	last := host[strings.LastIndexByte(host, '.')+1:]
	if _, err := strconv.ParseUint(last, 10, 64); err == nil || strings.HasPrefix(last, "0x") {
		if ip, err := netip.ParseAddr(host); err != nil || !ip.Is4() {
			return false
		}
	}
	if len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) > 63 || !mobileHost.MatchString(label) {
			return false
		}
	}
	if u.Host != host {
		port, err := strconv.ParseUint(u.Port(), 10, 16)
		if u.Scheme != "https" || err != nil || port == 0 || u.Host != host+":"+strconv.FormatUint(port, 10) {
			return false
		}
	}
	return true
}

// WithMobileClients enables native sign-in on a copy. Each public client
// has an exact list of registered HTTPS or private app callbacks.
func (s *Service) WithMobileClients(clients map[string][]string) (*Service, error) {
	if _, ok := s.cfg.Store.(MobileStore); !ok || len(clients) == 0 {
		return nil, ErrInvalid
	}
	next := *s
	next.mobile = make(map[string][]string, len(clients))
	for id, uris := range clients {
		if len(id) > 128 || !mobileText.MatchString(id) || len(uris) == 0 {
			return nil, ErrInvalid
		}
		for i, uri := range uris {
			if !validCallback(uri) || slices.Contains(uris[:i], uri) {
				return nil, ErrInvalid
			}
		}
		next.mobile[id] = slices.Clone(uris)
	}
	return &next, nil
}

// MobileAuthorization is the complete, public browser handoff.
type MobileAuthorization = api.MobileAuthorization

// ValidateMobileAuthorization checks the initial browser request before
// navigation. The confirmation endpoint repeats these checks.
func (s *Service) ValidateMobileAuthorization(v MobileAuthorization) error {
	if v.ResponseType != "code" || v.CodeChallengeMethod != "S256" || len(v.State) < 22 || len(v.State) > 256 || !mobileText.MatchString(v.State) || !slices.Contains(s.mobile[v.ClientId], v.RedirectUri) {
		return ErrInvalid
	}
	if _, ok := session.Digest(v.CodeChallenge); !ok {
		return ErrInvalid
	}
	return nil
}

func (s *Service) mobileRequest(ctx context.Context, m MobileRequest) (MobileResult, error) {
	m.FreshAuthMaxAge = s.cfg.FreshAuthMaxAge
	m.Admit = s.cfg.Admit
	m.Clock = s.cfg.Clock
	m.IdleTimeout = s.cfg.IdleTimeout
	m.Lifetime = min(s.cfg.Lifetime, 30*24*time.Hour)
	m.Registered = func(id string) bool { return len(s.mobile[id]) > 0 }
	return s.cfg.Store.(MobileStore).ApplyMobile(ctx, m)
}

func challenge(v MobileAuthorization) [32]byte {
	b, _ := base64.RawURLEncoding.Strict().DecodeString(v.CodeChallenge)
	return [32]byte(b)
}

func nativeHeaders(r *http.Request) bool {
	return len(r.Header.Values("Origin")) == 0 && len(r.Header.Values("Cookie")) == 0 && len(r.Header.Values("X-CSRF-Token")) == 0
}

func bearerDigest(r *http.Request) ([32]byte, bool) {
	scheme, value, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	h, valid := session.Digest(value)
	return h, len(r.Header.Values("Authorization")) == 1 && ok && strings.EqualFold(scheme, "Bearer") && valid
}

func (s *Service) mobileAccess(r *http.Request) (MobileResult, error) {
	h, ok := bearerDigest(r)
	if s.mobile == nil || !nativeHeaders(r) || !ok {
		return MobileResult{}, ErrUnauthorized
	}
	return s.mobileRequest(r.Context(), MobileRequest{Operation: MobileAccess, Input: h})
}

// AuthenticateMobile validates a cookie-free bearer request on a product
// route served over HTTPS. The product still checks object permissions.
func (s *Service) AuthenticateMobile(r *http.Request) (Account, uuid.UUID, error) {
	m, err := s.mobileAccess(r)
	if err != nil {
		return Account{}, uuid.Nil, err
	}
	return m.Credential.Account, m.SessionID, nil
}
