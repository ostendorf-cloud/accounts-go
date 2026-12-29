// SPDX-License-Identifier: Apache-2.0

package accounts_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"image"
	"image/png"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	accounts "github.com/ostendorf-cloud/accounts-go"
)

type uploadStore struct {
	accounts.Store
	accounts.IdleSessionStore
	accounts.ProfileStore
	mu                   sync.Mutex
	now, expiry, lastUse time.Time
	access, family       [32]byte
	saved                bool
}

func (s *uploadStore) Now() time.Time { return s.now }

func (s *uploadStore) ApplyMobile(_ context.Context, m accounts.MobileRequest) (accounts.MobileResult, error) {
	if m.Operation != accounts.MobileAccess || m.Input != s.access {
		return accounts.MobileResult{}, accounts.ErrUnauthorized
	}
	return accounts.MobileResult{SessionHash: s.family}, nil
}

func (s *uploadStore) SavePicture(context.Context, accounts.Credential, [32]byte, accounts.Clock, []byte, *uuid.UUID) (accounts.Profile, error) {
	s.saved = true
	return accounts.Profile{}, nil
}

type guardedStore struct{ *uploadStore }

func (s guardedStore) MobileProfileWriter(access [32]byte, idle time.Duration) accounts.ProfileWriter {
	return uploadWriter{s.uploadStore, access, idle}
}

type uploadWriter struct {
	*uploadStore
	digest [32]byte
	idle   time.Duration
}

func (w uploadWriter) SavePicture(_ context.Context, _ accounts.Credential, h [32]byte, clock accounts.Clock, _ []byte, v *uuid.UUID) (accounts.Profile, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := clock.Now()
	if h != w.family || w.digest != w.access || !now.Before(w.expiry) || w.idle > 0 && !now.Before(w.lastUse.Add(w.idle)) {
		return accounts.Profile{}, accounts.ErrUnauthorized
	}
	w.saved = true
	return accounts.Profile{PictureVersion: v}, nil
}

type uploadReader struct {
	io.Reader
	beforeRead func()
}

func (r uploadReader) Read(b []byte) (int, error) {
	r.beforeRead()
	return r.Reader.Read(b)
}

func TestCustomMobilePicture(t *testing.T) {
	t.Parallel()
	var data bytes.Buffer
	if err := png.Encode(&data, image.NewRGBA(image.Rect(0, 0, 20, 20))); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*uploadStore)
		status int
	}{
		{"active", func(*uploadStore) {}, 200},
		{"rotated", func(s *uploadStore) { s.access = sha256.Sum256([]byte("next")) }, 401},
		{"expired", func(s *uploadStore) { s.now = s.expiry }, 401},
		{"idle", func(s *uploadStore) { s.now = s.lastUse.Add(10 * time.Minute) }, 401},
		{"unsupported", nil, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Unix(1900000000, 0)
			value := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
			s := &uploadStore{now: now, lastUse: now.Add(-time.Minute), expiry: now.Add(10 * time.Minute), access: sha256.Sum256([]byte(value)), family: sha256.Sum256([]byte("family"))}
			var store accounts.Store = s
			if tc.change != nil {
				store = guardedStore{s}
			}
			svc, err := accounts.New(accounts.Config{Store: store, Clock: s, Lifetime: time.Hour, IdleTimeout: 10 * time.Minute, Admit: func(context.Context, accounts.Account) bool { return true }, Allow: func(context.Context, string) bool { return true }})
			if err != nil {
				t.Fatal(err)
			}
			svc, err = svc.WithProfiles(func(context.Context, accounts.Account, uuid.UUID) bool { return true })
			if err != nil {
				t.Fatal(err)
			}
			svc, err = svc.WithMobileClients(map[string][]string{"phone": {"my-wishes://auth/callback"}})
			if err != nil {
				t.Fatal(err)
			}
			h, err := svc.Handler("https://example.org", "__Host-sid", "__Host-proof")
			if err != nil {
				t.Fatal(err)
			}
			changed := false
			body := uploadReader{bytes.NewReader(data.Bytes()), sync.OnceFunc(func() {
				if tc.change != nil {
					tc.change(s)
					changed = true
				}
			})}
			req := httptest.NewRequest("PUT", "/v1/accounts/current/profile/picture", body)
			req.Header.Set("Authorization", "Bearer "+value)
			req.Header.Set("Content-Type", "image/png")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status || s.saved != (tc.status == 200) || tc.change != nil && !changed || tc.status == 401 && !strings.Contains(w.Body.String(), "unauthorized") {
				t.Fatalf("status %d, saved %t, read %t", w.Code, s.saved, changed)
			}
		})
	}
}
