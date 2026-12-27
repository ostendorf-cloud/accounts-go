// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func database(t *testing.T) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	cfg, err := pgxpool.ParseConfig(os.Getenv("ACCOUNTS_TEST_DATABASE"))
	must(t, err)
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(admin.Close)
	name := "test_" + uuid.New().String()[:8]
	_, err = admin.Exec(ctx, "CREATE DATABASE "+name)
	must(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(context.Background(), "DROP DATABASE "+name+" WITH (FORCE)")
		if err != nil {
			t.Error(err)
		}
	})
	cfg = cfg.Copy()
	cfg.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(pool.Close)
	must(t, Migrate(ctx, pool))
	return pool
}

func TestStorage(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	store := NewPostgres(pool)
	now := time.Unix(1800000000, 0)
	c := Credential{Account: Account{uuid.New(), "Test@example.org"}, EmailKey: "test@example.org"}
	s := Session{ID: uuid.New(), CreatedAt: now, ExpiresAt: now}
	if store.Create(ctx, c, s) == nil {
		t.Fatal("accepted empty lifetime")
	}
	if _, err := store.Find(ctx, c.EmailKey); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("partial signup", err)
	}
	s.ExpiresAt = now.Add(time.Hour)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- store.Create(ctx, c, s) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	if !errors.Is(b, ErrConflict) {
		t.Fatal(b)
	}
	snapshot := func() string {
		t.Helper()
		var value string
		must(t, pool.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(a)) FROM accounts a),
 (SELECT jsonb_agg(to_jsonb(s)) FROM sessions s),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY table_name, ordinal_position)
 FROM information_schema.columns c WHERE table_schema='public' AND table_name IN ('accounts','sessions')),
 (SELECT jsonb_agg(indexdef ORDER BY indexname) FROM pg_indexes WHERE schemaname='public' AND tablename IN ('accounts','sessions')),
 (SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY conname) FROM pg_constraint WHERE conrelid IN ('accounts'::regclass,'sessions'::regclass)))::text`).Scan(&value))
		return value
	}
	before := snapshot()
	must(t, Rollback(ctx, pool))
	var hidden bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.accounts') IS NULL AND to_regclass('public.sessions') IS NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("tables still visible")
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("round trip changed schema or data")
	}
	for _, stmt := range []string{"UPDATE accounts SET email=''", "UPDATE accounts SET email_key=''", "UPDATE sessions SET csrf_hash='x'", "UPDATE sessions SET token_hash='x'", "UPDATE sessions SET account_id=gen_random_uuid()"} {
		if _, err := pool.Exec(ctx, stmt); err == nil {
			t.Error("missing constraint", stmt)
		}
	}
	if _, _, err := store.Active(ctx, s.TokenHash, s.ExpiresAt); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired", err)
	}
}
