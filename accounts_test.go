// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"golang.org/x/crypto/argon2"
)

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func config(store Store) Config {
	return Config{store, &clock{time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}, time.Hour, func(context.Context, Account) bool { return true }, func(context.Context, string) bool { return true }}
}

func TestLegacy(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	store := NewPostgres(pool)
	cfg := config(store)
	service, err := New(cfg)
	must(t, err)
	const email = "Reader@example.org"
	const key = "reader@example.org"
	const value = "legacy phrase"
	id := uuid.MustParse("54e54171-64ac-4739-a5b1-bb88ee9a78a3")
	salt := []byte("syntheticfixture")
	enc := base64.RawStdEncoding
	hash := "$argon2id$v=19$m=19456,t=2,p=1$" + enc.EncodeToString(salt) + "$" + enc.EncodeToString(argon2.IDKey([]byte(value), salt, 2, 19456, 1, 32))
	now := cfg.Clock.Now()
	token := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	digest := sha256.Sum256([]byte(token))
	must(t, store.Create(ctx, Credential{Account{id, email}, key, &hash}, Session{uuid.New(), digest, [32]byte{1}, now, now.Add(time.Hour)}))
	a, err := service.Current(ctx, token)
	must(t, err)
	g, err := service.Login(ctx, " READER@example.org ", value)
	must(t, err)
	c, err := store.Find(ctx, key)
	must(t, err)
	if a.ID != id || g.Account != a || *c.PasswordHash != hash {
		t.Fatal("import changed")
	}
	for _, input := range []string{key, "absent@example.org"} {
		if _, err = service.Login(ctx, input, "incorrect"); !errors.Is(err, ErrUnauthorized) {
			t.Fatal(err)
		}
	}
	cfg.Clock.(*clock).now = now.Add(time.Hour)
	if _, err = service.Current(ctx, g.Token); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expiry", err)
	}
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL")
	must(t, err)
	if _, err = service.Login(ctx, key, value); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("passwordless", err)
	}
}

// Pause after verification to force an otherwise rare interleaving.
type delayedStore struct {
	Store
	ready, resume chan struct{}
}

func (d delayedStore) Issue(ctx context.Context, c Credential, s Session) error {
	close(d.ready)
	<-d.resume
	return d.Store.Issue(ctx, c, s)
}

func TestStaleLogin(t *testing.T) {
	for _, change := range []string{"password", "delete"} {
		t.Run(change, func(t *testing.T) {
			pool := database(t)
			ctx := t.Context()
			d := delayedStore{NewPostgres(pool), make(chan struct{}), make(chan struct{})}
			s, err := New(config(d))
			must(t, err)
			const value = "example password"
			g, err := s.Signup(ctx, "a@example.org", value)
			must(t, err)
			result := make(chan error, 1)
			go func() { _, err := s.Login(ctx, g.Account.Email, value); result <- err }()
			select {
			case <-d.ready:
			case err := <-result:
				t.Fatal(err)
			}
			if change == "password" {
				err = s.ChangePassword(ctx, g.Token, g.CSRF, value, "updated phrase")
			} else {
				_, err = pool.Exec(ctx, "UPDATE accounts SET deleted_at=now()")
			}
			close(d.resume)
			must(t, err)
			if err = <-result; !errors.Is(err, ErrUnauthorized) {
				t.Fatal("stale login", err)
			}
			if _, err = s.Current(ctx, g.Token); !errors.Is(err, ErrUnauthorized) {
				t.Fatal("old session", err)
			}
		})
	}
}

func TestRevokedSnapshot(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	store := NewPostgres(pool)
	cfg := config(store)
	s, err := New(cfg)
	must(t, err)
	g, err := s.Signup(ctx, "revoked@example.org", "synthetic password")
	must(t, err)
	h := sha256.Sum256([]byte(g.Token))
	now := cfg.Clock.Now()
	c, _, err := store.Active(ctx, h, now)
	must(t, err)
	must(t, s.Logout(ctx, g.Token, g.CSRF))
	if err = store.ReplacePassword(ctx, c, h, "unused", now); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("revoked change", err)
	}
}
