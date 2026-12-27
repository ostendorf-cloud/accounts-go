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
	must(t, Rollback(ctx, pool))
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
	must(t, Migrate(ctx, pool))
	_, err := pool.Exec(ctx, `INSERT INTO totp_enrollments(id,account_id,session_id,key_version,secret_ciphertext,pending_expires_at,created_at,updated_at)
 VALUES ($1,$2,$3,'old',$4,$5,$6,$6)`, uuid.New(), c.ID, s.ID, make([]byte, 48), s.ExpiresAt, now)
	must(t, err)
	snapshot := func() string {
		t.Helper()
		var value string
		must(t, pool.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM totp_enrollments e),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM totp_recovery_codes r),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM totp_challenges t),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM accounts a),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM sessions s),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY table_name, ordinal_position)
 FROM information_schema.columns c WHERE table_schema='public' AND table_name IN ('accounts','sessions','totp_enrollments','totp_challenges','totp_recovery_codes')),
 (SELECT jsonb_agg(indexdef ORDER BY indexname) FROM pg_indexes WHERE schemaname='public' AND tablename IN ('accounts','sessions','totp_enrollments','totp_challenges','totp_recovery_codes')),
 (SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY conname) FROM pg_constraint WHERE conrelid IN ('accounts'::regclass,'sessions'::regclass,'totp_enrollments'::regclass,'totp_challenges'::regclass,'totp_recovery_codes'::regclass)))::text`).Scan(&value))
		return value
	}
	before := snapshot()
	must(t, Rollback(ctx, pool))
	var hidden bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.totp_enrollments') IS NULL AND to_regclass('public.accounts') IS NOT NULL AND to_regclass('public.sessions') IS NOT NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("partial rollback")
	}
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("partial restore")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.accounts') IS NULL AND to_regclass('public.sessions') IS NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("tables still visible")
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("round trip changed schema or data")
	}
	for _, stmt := range []string{"UPDATE totp_enrollments SET session_id=NULL", "UPDATE totp_enrollments SET last_used_step=-1", "UPDATE totp_enrollments SET secret_ciphertext='x'", "UPDATE totp_enrollments SET key_version=''", "UPDATE accounts SET email=''", "UPDATE accounts SET email_key=''", "UPDATE sessions SET csrf_hash='x'", "UPDATE sessions SET token_hash='x'", "UPDATE sessions SET account_id=gen_random_uuid()"} {
		if _, err := pool.Exec(ctx, stmt); err == nil {
			t.Error("missing constraint", stmt)
		}
	}
	if _, _, err := store.Active(ctx, s.TokenHash, s.ExpiresAt); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired", err)
	}
}
