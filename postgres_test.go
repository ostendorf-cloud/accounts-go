// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/ostendorf-cloud/accounts-go/internal/api"
	"github.com/ostendorf-cloud/accounts-go/internal/password"
	db "github.com/ostendorf-cloud/accounts-go/internal/postgres"
	"github.com/ostendorf-cloud/accounts-go/internal/session"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func emptyDatabase(t *testing.T) *pgxpool.Pool {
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
	return pool
}

func database(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool := emptyDatabase(t)
	must(t, Migrate(t.Context(), pool))
	return pool
}

func databaseAt(t *testing.T, version int64, exclude ...int64) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	pool := emptyDatabase(t)
	db := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { must(t, db.Close()) })
	provider, err := goose.NewProvider(goose.DialectPostgres, db, os.DirFS("internal/postgres/migrations"),
		goose.WithTableName("accounts_go_version"), goose.WithDisableGlobalRegistry(true),
		goose.WithExcludeVersions(exclude))
	must(t, err)
	_, err = provider.UpTo(ctx, version)
	must(t, err)
	return pool
}

func TestPopulatedFoundationUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261227083824)

	service, err := New(config(NewPostgres(pool)))
	must(t, err)
	grant := legacySignup(t, pool, service)
	must(t, Migrate(ctx, pool))
	current, err := service.Current(ctx, grant.Token)
	must(t, err)
	fresh, err := service.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	if current != grant.Account || fresh.Account != grant.Account {
		t.Fatal("upgrade changed the account behind the session or password")
	}
}

func TestPopulatedPasskeyUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261227104136)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	g := legacySignup(t, pool, s)
	key := fixture(g.Account.ID)
	private := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	cose, err := cbor.Marshal(map[int]any{1: 1, 3: -8, -1: 6, -2: []byte(private.Public().(ed25519.PublicKey))})
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO passkey_credentials VALUES ($1,$2,$3,0,'{usb}',$4,true,false,true,'none',$5,$5)", key.id, g.Account.ID, cose, make([]byte, 16), s.cfg.Clock.Now())
	must(t, err)
	var fresh bool
	must(t, pool.QueryRow(ctx, `SELECT to_regnamespace('accounts_go_oidc_rollback') IS NULL
 AND to_regclass('public.oidc_identities') IS NULL AND to_regclass('public.oidc_attempts') IS NULL`).Scan(&fresh))
	if !fresh {
		t.Fatal("expected a schema without OIDC")
	}
	must(t, Migrate(ctx, pool))
	current, err := s.Current(ctx, g.Token)
	must(t, err)
	login, err := assertion(t, s, key, 13, 1)()
	must(t, err)
	if current != g.Account || login.Account != g.Account {
		t.Fatal("upgrade changed the account or its passkey")
	}
	provider, issuer := testProvider(t, s, "https://accounts.google.com")
	_, err = issuer.login(t, provider)
	must(t, err)
}

func TestStorage(t *testing.T) {
	for _, name := range []string{"public", "accounts_go"} {
		t.Run(name, func(t *testing.T) { checkStorage(t, name) })
	}
}

func checkStorage(t *testing.T, name string) {
	pool := emptyDatabase(t)
	ctx := t.Context()
	cfg := PostgresConfig{Schema: name}
	must(t, cfg.Migrate(ctx, pool))
	store, err := cfg.NewPostgres(pool)
	must(t, err)
	if name != "public" {
		// Only the fixture connection uses this path for unqualified test statements.
		fixture := pool.Config()
		fixture.ConnConfig.RuntimeParams["search_path"] = name
		pool, err = pgxpool.NewWithConfig(ctx, fixture)
		must(t, err)
		t.Cleanup(pool.Close)
	}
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
	must(t, cfg.Migrate(ctx, pool))
	_, err = pool.Exec(ctx, `INSERT INTO totp_enrollments(id,account_id,session_id,key_version,secret_ciphertext,pending_expires_at,created_at,updated_at)
 VALUES ($1,$2,$3,'old',$4,$5,$6,$6)`, uuid.New(), c.ID, s.ID, make([]byte, 48), s.ExpiresAt, now)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO totp_recovery_codes(id,enrollment_id,code_hash,used_at,created_at,updated_at)
 SELECT gen_random_uuid(),id,$1,created_at,created_at,created_at FROM totp_enrollments`, make([]byte, 32))
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO totp_challenges(id,enrollment_id,challenge_hash,password_digest,expires_at,created_at,updated_at)
 SELECT gen_random_uuid(),id,$1,$1,pending_expires_at,created_at,created_at FROM totp_enrollments`, make([]byte, 32))
	must(t, err)
	importID, err := uuid.NewV7()
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO microsoft_identity_imports(id,account_id,client_id,subject,email,issuer,challenge_id,linked_at,created_at,updated_at)
 SELECT $1,$2,'client','subject','a@example.org',$3,id,$4,$4,$4 FROM totp_challenges`, importID, c.ID, tenantIssuer(tenantID), now)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO passkey_credentials VALUES ('id',$1,'key',4294967295,'{usb}',$2,true,false,true,'none',$3,$3)`, c.ID, make([]byte, 16), now)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO passkey_ceremonies VALUES ($1,'credential','example.org','https://example.org',$2,$3,'{}',$4,$5)`, make([]byte, 32), c.ID, s.ID, now, now.Add(5*time.Minute))
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO oidc_identities VALUES ('issuer','subject',$1,$2)`, c.ID, now)
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO oidc_identity_emails VALUES (gen_random_uuid(),'issuer','subject','a@example.org',$1,$1)", now)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO oidc_attempts VALUES ($1,$1,$1,'demo','issuer','client','redirect',$1,'credential','S256','proof',$2,$3,$4,$5)`, make([]byte, 32), c.ID, s.ID, now, now.Add(5*time.Minute))
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO oidc_returns
 (id,state_hash,browser_hash,config_hash,session_hash,provider_id,landing_path,kind,phase,operation,account_id,session_id,created_at,updated_at,deadline,expires_at)
 VALUES(gen_random_uuid(),$1,$1,$1,$1,'demo','/resume','credential','pending','link_oidc',$2,$3,$4,$4,$5,$5)`, make([]byte, 32), c.ID, s.ID, now, now.Add(5*time.Minute))
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO account_mail_tokens VALUES ($1,'confirmation',$2,$3,$4,$5),($1,'password_reset',$2,sha256('reset'),$4,$5),($1,'deletion',$2,sha256('deletion'),$4,$5)", c.ID, c.EmailKey, make([]byte, 32), now, s.ExpiresAt)
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO api_keys (id,account_id,name,scope,token_hash,created_at,updated_at,last_used_at,expires_at) VALUES (gen_random_uuid(),$1,'demo','read',$2,$3,$3,$3,$4)", c.ID, make([]byte, 32), now, s.ExpiresAt)
	must(t, err)
	var indexed bool
	must(t, pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_indexes WHERE schemaname=current_schema() AND tablename='api_keys' AND indexdef LIKE '%(account_id, id)%')").Scan(&indexed))
	if !indexed {
		t.Fatal("missing account index")
	}
	_, err = pool.Exec(ctx, "INSERT INTO account_deletions VALUES (gen_random_uuid(),now(),NULL),(gen_random_uuid(),now(),now())")
	must(t, err)
	must(t, pool.QueryRow(ctx, "SELECT EXISTS (SELECT FROM pg_indexes WHERE schemaname=current_schema() AND tablename='account_deletions' AND indexdef LIKE '%(requested_at, account_id) WHERE (completed_at IS NULL)%')").Scan(&indexed))
	if !indexed {
		t.Fatal("missing pending deletion index")
	}
	_, err = pool.Exec(ctx, "INSERT INTO account_profiles VALUES ($1,$2,'Ada','jpeg',$3,$4,$4)", uuid.New(), c.ID, uuid.New(), now)
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO apple_refresh_tokens VALUES(gen_random_uuid(),$1,'demo','person','v1',sha256('fixture'),$2,$2)", c.ID, now)
	must(t, err)
	// A dropped and restored column gets a new position, which two fields report.
	snapshot := func() string {
		t.Helper()
		var value string
		must(t, pool.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM mobile_tokens t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM mobile_authorizations t),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM apple_refresh_tokens t),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM account_profiles p),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM email_passkey_policies l),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM email_passkey_selections l),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM email_passkey_challenges l),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM email_passkey_codes l),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM email_sign_ins l),
 (SELECT jsonb_agg(to_jsonb(l) ORDER BY id) FROM oidc_identity_emails l),
 (SELECT jsonb_agg(to_jsonb(z) ORDER BY id) FROM credential_authorizations z),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY account_id) FROM account_deletions d),
 (SELECT jsonb_agg(to_jsonb(k)) FROM api_keys k),
 (SELECT jsonb_agg(to_jsonb(m) ORDER BY purpose) FROM account_mail_tokens m),
 (SELECT jsonb_agg(to_jsonb(i)) FROM oidc_identities i),
 (SELECT jsonb_agg(to_jsonb(o)) FROM oidc_attempts o),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM invitations r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM invitation_acceptances r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM invitation_flows r),
 (SELECT jsonb_agg(to_jsonb(r)) FROM microsoft_identity_imports r),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM oidc_returns r),
 (SELECT jsonb_agg(to_jsonb(k) ORDER BY credential_id) FROM passkey_credentials k),
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY browser_hash) FROM passkey_ceremonies p),
 (SELECT jsonb_agg(to_jsonb(e) ORDER BY id) FROM totp_enrollments e),
 (SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM totp_recovery_codes r),
 (SELECT jsonb_agg(to_jsonb(t) ORDER BY id) FROM totp_challenges t),
 (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM accounts a),
 (SELECT jsonb_agg(to_jsonb(s) ORDER BY id) FROM sessions s),
 (SELECT jsonb_agg(to_jsonb(c)-'ordinal_position'-'dtd_identifier' ORDER BY table_name, column_name)
 FROM information_schema.columns c WHERE table_schema=current_schema() AND table_name IN ('mobile_tokens','mobile_authorizations','apple_refresh_tokens','invitations','invitation_acceptances','invitation_flows','microsoft_identity_imports','email_sign_ins','email_passkey_policies','email_passkey_selections','email_passkey_challenges','email_passkey_codes','oidc_returns','account_profiles','oidc_identity_emails','credential_authorizations','accounts','sessions','totp_enrollments','totp_challenges','totp_recovery_codes','passkey_credentials','passkey_ceremonies','oidc_identities','oidc_attempts','account_mail_tokens','account_deletions','deletion_challenges','api_keys')),
 (SELECT jsonb_agg(indexdef ORDER BY indexname) FROM pg_indexes WHERE schemaname=current_schema() AND tablename IN ('mobile_tokens','mobile_authorizations','apple_refresh_tokens','invitations','invitation_acceptances','invitation_flows','microsoft_identity_imports','email_sign_ins','email_passkey_policies','email_passkey_selections','email_passkey_challenges','email_passkey_codes','oidc_returns','account_profiles','oidc_identity_emails','credential_authorizations','accounts','sessions','totp_enrollments','totp_challenges','totp_recovery_codes','passkey_credentials','passkey_ceremonies','oidc_identities','oidc_attempts','account_mail_tokens','account_deletions','deletion_challenges','api_keys')),
 (SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY conname) FROM pg_constraint WHERE conrelid IN ('mobile_tokens'::regclass,'mobile_authorizations'::regclass,'apple_refresh_tokens'::regclass,'invitations'::regclass,'invitation_acceptances'::regclass,'invitation_flows'::regclass,'microsoft_identity_imports'::regclass,'email_sign_ins'::regclass,'email_passkey_policies'::regclass,'email_passkey_selections'::regclass,'email_passkey_challenges'::regclass,'email_passkey_codes'::regclass,'oidc_returns'::regclass,'account_profiles'::regclass,'oidc_identity_emails'::regclass,'credential_authorizations'::regclass,'accounts'::regclass,'sessions'::regclass,'totp_enrollments'::regclass,'totp_challenges'::regclass,'totp_recovery_codes'::regclass,'passkey_credentials'::regclass,'passkey_ceremonies'::regclass,'oidc_identities'::regclass,'oidc_attempts'::regclass,'account_mail_tokens'::regclass,'account_deletions'::regclass,'deletion_challenges'::regclass,'api_keys'::regclass)))::text`).Scan(&value))
		return value
	}
	var indices int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename='credential_authorizations' AND indexname LIKE 'authorization_%'").Scan(&indices))
	if indices != 5 {
		t.Fatal("missing authorization index")
	}
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename='oidc_returns'").Scan(&indices))
	if indices != 5 {
		t.Fatal("missing return index")
	}
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename='microsoft_identity_imports'").Scan(&indices))
	if indices != 4 {
		t.Fatal("missing import index")
	}

	_, err = pool.Exec(ctx, "INSERT INTO email_sign_ins VALUES(gen_random_uuid(),'a@example.org','a@example.org',$1,NULL,$2,$3,$3,$4,NULL)", c.ID, make([]byte, 32), now, s.ExpiresAt)
	must(t, err)
	scope := "team"
	var inviteID uuid.UUID
	for n, v := range []struct {
		issuer *uuid.UUID
		scope  *string
	}{{&c.ID, nil}, {&c.ID, &scope}, {nil, nil}} {
		id, err := uuid.NewV7()
		must(t, err)
		if n == 0 {
			inviteID = id
		}
		_, err = pool.Exec(ctx, `INSERT INTO invitations(id,issuer_id,scope,token_hash,delivery,inviter,purpose,payload,created_at,updated_at,expires_at,max_uses,uses)
 VALUES($1,$2,$3,$4,'link','Alex','Workshop','{"team": 1}',$5,$5,$6,2,1)`, id, v.issuer, v.scope, bytes.Repeat([]byte{byte(n)}, 32), now, s.ExpiresAt)
		must(t, err)
		acceptanceID, err := uuid.NewV7()
		must(t, err)
		_, err = pool.Exec(ctx, "INSERT INTO invitation_acceptances VALUES($1,$2,$3,$4,$4)", acceptanceID, id, c.ID, now)
		must(t, err)
		flowID, err := uuid.NewV7()
		must(t, err)
		_, err = pool.Exec(ctx, "INSERT INTO invitation_flows VALUES($1,$2,'session',$3,NULL,$4,$4,$5)", flowID, id, bytes.Repeat([]byte{byte(n)}, 32), now, s.ExpiresAt)
		must(t, err)
	}
	_, err = pool.Exec(ctx, `UPDATE sessions SET last_used_at=created_at;
INSERT INTO oidc_returns(id,state_hash,browser_hash,config_hash,provider_id,landing_path,kind,phase,issuer,subject,email,email_verified,created_at,updated_at,deadline,expires_at)
SELECT gen_random_uuid(),sha256('ready'),browser_hash,config_hash,provider_id,landing_path,'login','ready','issuer','subject','a@example.org',true,created_at,updated_at,deadline,created_at+interval '1 minute' FROM oidc_returns;
UPDATE account_profiles SET first_name='Ada',last_name='Lovelace';
UPDATE oidc_returns SET seed_given_name='Ada',seed_family_name='Lovelace',seed_name='A',seed_picture_url='https://example.org/a' WHERE email_verified AND phase='ready' AND kind='login'`)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mobile_authorizations VALUES(gen_random_uuid(),$1,'demo','app-demo://auth/callback',sha256('code'),sha256('proof'),$2,$2,$3)`, s.ID, now, s.ExpiresAt)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO mobile_tokens VALUES(gen_random_uuid(),$1,'demo',sha256('access'),sha256('refresh'),$2,$2,$3,$3,$2)`, s.ID, now, s.ExpiresAt)
	must(t, err)
	must(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema() AND tablename IN ('mobile_tokens','mobile_authorizations') AND indexdef ~ ' USING btree [(](session_id|expires_at)[)]$'`).Scan(&indices))
	if indices != 4 {
		t.Fatal("mobile indexes")
	}
	_, err = pool.Exec(ctx, `INSERT INTO email_passkey_policies SELECT gen_random_uuid(),account_id,created_at,updated_at FROM passkey_credentials;
 INSERT INTO email_passkey_selections SELECT gen_random_uuid(),account_id,created_at,updated_at,credential_id FROM passkey_credentials;
 INSERT INTO email_passkey_codes SELECT gen_random_uuid(),account_id,created_at,updated_at,sha256('code'),NULL FROM passkey_credentials;
 INSERT INTO email_passkey_challenges(id,account_id,created_at,updated_at,expires_at,challenge_hash,stage,email_binding)
 SELECT gen_random_uuid(),account_id,created_at,updated_at,created_at+interval '5 minutes',sha256('challenge'),'login',sha256('mail') FROM passkey_credentials`)
	must(t, err)
	before := snapshot()
	if name != "public" {
		for depth := 1; depth <= 22; depth++ {
			for range depth {
				must(t, cfg.Rollback(ctx, pool))
			}
			must(t, cfg.Migrate(ctx, pool))
			if before != snapshot() {
				t.Fatalf("storage changed at depth %d", depth)
			}
		}
		checkStorageConstraints(t, pool)
		key, err := store.(PasskeyStore).PasskeyOwner(ctx, []byte("id"))
		must(t, err)
		owner, err := store.(OIDCStore).Owner(ctx, Identity{Issuer: "issuer", Subject: "subject"})
		must(t, err)
		profile, err := store.(ProfileStore).ReadProfile(ctx, c.ID)
		must(t, err)
		if key.ID != c.ID || owner.ID != c.ID || profile.DisplayName == nil || *profile.DisplayName != "Ada" {
			t.Fatal("wrong installation")
		}
		return
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenDeletion bool
	must(t, pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM account_mail_tokens)=2 AND NOT EXISTS(SELECT FROM account_mail_tokens WHERE purpose='deletion')
 AND EXISTS(SELECT FROM accounts_go_deletion_links_rollback.account_mail_tokens WHERE purpose='deletion')`).Scan(&hiddenDeletion))
	must(t, Migrate(ctx, pool))
	if !hiddenDeletion || before != snapshot() {
		t.Fatal("deletion link rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenScope bool
	must(t, pool.QueryRow(ctx, `SELECT (SELECT array_agg(id) FROM invitations)=ARRAY[$1::uuid]
 AND (SELECT count(*) FROM invitation_acceptances)=1 AND (SELECT count(*) FROM invitation_flows)=1
 AND (SELECT count(*) FROM accounts_go_scoped_invitations_rollback.invitations)=2
 AND (SELECT count(*) FROM accounts_go_scoped_invitations_rollback.invitation_acceptances)=2
 AND (SELECT count(*) FROM accounts_go_scoped_invitations_rollback.invitation_flows)=2
 AND NOT EXISTS(SELECT FROM information_schema.columns WHERE table_schema='public' AND table_name='invitations' AND (column_name='scope' OR column_name='issuer_id' AND is_nullable='YES'))`, inviteID).Scan(&hiddenScope))
	must(t, Migrate(ctx, pool))
	if !hiddenScope || before != snapshot() {
		t.Fatal("scoped invitation rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenInvite bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.invitations') IS NULL AND EXISTS(TABLE accounts_go_invitations_rollback.invitations)").Scan(&hiddenInvite))
	must(t, Migrate(ctx, pool))
	if !hiddenInvite || before != snapshot() {
		t.Fatal("invitation rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenImport bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.microsoft_identity_imports') IS NULL AND EXISTS(TABLE accounts_go_microsoft_identity_imports_rollback.microsoft_identity_imports)").Scan(&hiddenImport))
	must(t, Migrate(ctx, pool))
	if !hiddenImport || before != snapshot() {
		t.Fatal("import rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenLink bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.email_sign_ins') IS NULL AND EXISTS(TABLE accounts_go_email_sign_ins_rollback.email_sign_ins)").Scan(&hiddenLink))
	must(t, Migrate(ctx, pool))
	if !hiddenLink || before != snapshot() {
		t.Fatal("email sign-in rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenReturn bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.oidc_returns') IS NULL AND EXISTS(TABLE accounts_go_oidc_returns_rollback.oidc_returns)").Scan(&hiddenReturn))
	must(t, Migrate(ctx, pool))
	if !hiddenReturn || before != snapshot() {
		t.Fatal("return rollback changed storage")
	}
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var hiddenProfile bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.account_profiles') IS NULL AND EXISTS(TABLE accounts_go_account_profiles_rollback.account_profiles)").Scan(&hiddenProfile))
	must(t, Migrate(ctx, pool))
	if !hiddenProfile || snapshot() != before {
		t.Fatal("profile rollback changed storage")
	}
	for range 14 {
		must(t, Rollback(ctx, pool))
	}
	var hiddenEmail bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.oidc_identity_emails') IS NULL AND EXISTS(TABLE accounts_go_identity_emails_rollback.oidc_identity_emails)").Scan(&hiddenEmail))
	must(t, Migrate(ctx, pool))
	if !hiddenEmail || before != snapshot() {
		t.Fatal("identity email rollback changed storage")
	}
	for range 15 {
		must(t, Rollback(ctx, pool))
	}
	var hiddenAuth bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.credential_authorizations') IS NULL AND EXISTS(TABLE accounts_go_credential_authorizations_rollback.credential_authorizations) AND NOT EXISTS(TABLE passkey_ceremonies) AND NOT EXISTS(TABLE oidc_attempts)").Scan(&hiddenAuth))
	must(t, Migrate(ctx, pool))
	if !hiddenAuth || snapshot() != before {
		t.Fatal("authorization rollback changed storage")
	}
	for range 16 {
		must(t, Rollback(ctx, pool))
	}
	var deletionHidden bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.account_deletions') IS NULL AND to_regclass('accounts_go_account_deletions_rollback.account_deletions') IS NOT NULL AND to_regclass('public.api_keys') IS NOT NULL").Scan(&deletionHidden))
	must(t, Migrate(ctx, pool))
	if !deletionHidden || before != snapshot() {
		t.Fatal("deletion rollback changed storage")
	}
	for range 17 {
		must(t, Rollback(ctx, pool))
	}
	var keysHidden bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.account_mail_tokens') IS NOT NULL AND to_regclass('accounts_go_api_keys_rollback.api_keys') IS NOT NULL").Scan(&keysHidden))
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if !keysHidden || before != snapshot() {
		t.Fatal("key rollback")
	}
	for range 18 {
		must(t, Rollback(ctx, pool))
	}
	var moved bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.account_mail_tokens') IS NULL AND to_regclass('public.oidc_identities') IS NOT NULL").Scan(&moved))
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if !moved || before != snapshot() {
		t.Fatal("mail rollback")
	}

	for range 19 {
		must(t, Rollback(ctx, pool))
	}
	var hidden bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.oidc_identities') IS NULL AND to_regclass('public.oidc_attempts') IS NULL AND to_regclass('public.passkey_credentials') IS NOT NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("OIDC rollback")
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("OIDC restore")
	}
	for range 20 {
		must(t, Rollback(ctx, pool))
	}
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.passkey_credentials') IS NULL AND to_regclass('public.passkey_ceremonies') IS NULL AND to_regclass('public.totp_enrollments') IS NOT NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("passkey rollback")
	}
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("passkey restore")
	}
	for range 21 {
		must(t, Rollback(ctx, pool))
	}
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.totp_enrollments') IS NULL AND to_regclass('public.accounts') IS NOT NULL AND to_regclass('public.sessions') IS NOT NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("partial rollback")
	}
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("partial restore")
	}
	for range 22 {
		must(t, Rollback(ctx, pool))
	}
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('public.api_keys') IS NULL AND to_regclass('public.accounts') IS NULL AND to_regclass('public.sessions') IS NULL").Scan(&hidden))
	if !hidden {
		t.Fatal("tables still visible")
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	if before != snapshot() {
		t.Fatal("round trip changed schema or data")
	}
	checkStorageConstraints(t, pool)
	if _, _, err := store.Active(ctx, s.TokenHash, s.ExpiresAt); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("expired", err)
	}
}

func checkStorageConstraints(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := t.Context()
	for _, stmt := range []string{
		"UPDATE email_passkey_codes SET code_hash='x'", "UPDATE email_passkey_challenges SET browser_hash='x'", "UPDATE email_passkey_challenges SET challenge_hash='x'", "UPDATE email_passkey_challenges SET stage='selection'", "UPDATE email_passkey_challenges SET expires_at=created_at", "UPDATE email_passkey_selections SET credential_id=''", "UPDATE email_passkey_policies SET account_id=gen_random_uuid()",
		"UPDATE mobile_tokens SET client_id=' '", "UPDATE mobile_tokens SET access_hash='x'", "UPDATE mobile_tokens SET refresh_hash='x'", "UPDATE mobile_tokens SET rotated_at=expires_at", "UPDATE mobile_tokens SET rotated_at=created_at-interval '1 second'", "UPDATE mobile_tokens SET access_expires_at=created_at", "UPDATE mobile_tokens SET access_expires_at=expires_at+interval '1 second'", "UPDATE mobile_tokens SET session_id=gen_random_uuid()",
		"UPDATE mobile_authorizations SET client_id=' '", "UPDATE mobile_authorizations SET redirect_uri=''", "UPDATE mobile_authorizations SET challenge='x'", "UPDATE mobile_authorizations SET code_hash='x'", "UPDATE mobile_authorizations SET expires_at=created_at", "UPDATE mobile_authorizations SET updated_at=created_at-interval '1 second'", "UPDATE mobile_authorizations SET session_id=gen_random_uuid()",
		"UPDATE apple_refresh_tokens SET client_id=''", "UPDATE apple_refresh_tokens SET subject=''", "UPDATE apple_refresh_tokens SET key_version=''", "UPDATE apple_refresh_tokens SET secret_ciphertext='x'", "UPDATE apple_refresh_tokens SET secret_ciphertext=repeat('x',4125)::bytea", "UPDATE apple_refresh_tokens SET updated_at=created_at-interval '1 second'", "UPDATE apple_refresh_tokens SET account_id=gen_random_uuid()", "UPDATE oidc_returns SET refresh_key_version='v1'", "UPDATE oidc_returns SET refresh_ciphertext=sha256('fixture'),refresh_key_version='v1'",
		"UPDATE invitations SET scope=''", "UPDATE invitations SET scope='   '", "UPDATE invitations SET scope=repeat('a',101)", "UPDATE invitations SET issuer_id=gen_random_uuid()", "UPDATE invitations SET uses=3", "UPDATE invitations SET max_uses=0", "UPDATE invitations SET delivery='mail'", "UPDATE invitations SET confirmation_hash=token_hash", "UPDATE invitations SET expires_at=created_at", "UPDATE invitation_flows SET kind='other'", "UPDATE invitation_flows SET proof_hash='x'", "UPDATE invitation_acceptances SET invitation_id=gen_random_uuid()",
		"UPDATE microsoft_identity_imports SET subject=' '", "UPDATE microsoft_identity_imports SET client_id=''", "UPDATE microsoft_identity_imports SET email=''", "UPDATE microsoft_identity_imports SET issuer=NULL", "UPDATE microsoft_identity_imports SET issuer='wrong'", "UPDATE microsoft_identity_imports SET challenge_id=NULL", "UPDATE microsoft_identity_imports SET account_id=gen_random_uuid()",
		"UPDATE account_profiles SET first_name=chr(8195)",
		"UPDATE account_profiles SET last_name='A'||chr(8195)",
		"UPDATE oidc_returns SET seed_given_name=chr(8195) WHERE seed_given_name IS NOT NULL",
		"UPDATE oidc_returns SET seed_family_name=chr(8195)||'A' WHERE seed_family_name IS NOT NULL",
		"UPDATE oidc_returns SET seed_name='A'||chr(8195) WHERE seed_name IS NOT NULL",
		"UPDATE account_profiles SET first_name=' A'", "UPDATE account_profiles SET last_name=chr(133)", "UPDATE account_profiles SET first_name=repeat('a',101)",
		"UPDATE oidc_returns SET seed_name='a' WHERE phase!='ready'", "UPDATE oidc_returns SET seed_given_name=' '", "UPDATE oidc_returns SET seed_family_name='a'||chr(133)",
		"UPDATE oidc_returns SET seed_picture_url='https://user@example.org/a' WHERE email_verified", "UPDATE oidc_returns SET seed_picture_url='https://example.org/a?' WHERE email_verified",
		"UPDATE account_profiles SET display_name=''",
		"UPDATE account_profiles SET display_name='　'",
		"UPDATE account_profiles SET display_name=repeat('a',101)",
		"UPDATE account_profiles SET display_name='a'||chr(133)",
		"UPDATE account_profiles SET picture=NULL",
		"UPDATE account_profiles SET picture_version=NULL",
		"UPDATE account_profiles SET picture=''",
		"UPDATE account_profiles SET picture=repeat('a',262145)::bytea",
		"UPDATE account_profiles SET account_id=gen_random_uuid()",
		"INSERT INTO account_profiles SELECT gen_random_uuid(),account_id,NULL,NULL,NULL,now(),now() FROM account_profiles",
		"UPDATE sessions SET last_used_at=created_at-interval '1 second'", "UPDATE oidc_returns SET email_verified=true,email=NULL",
		"UPDATE oidc_returns SET state_hash='x'", "UPDATE oidc_returns SET browser_hash='x'", "UPDATE oidc_returns SET config_hash='x'", "UPDATE oidc_returns SET phase='ready'", "UPDATE oidc_returns SET operation=NULL", "UPDATE oidc_returns SET session_id=gen_random_uuid()", "UPDATE oidc_returns SET deadline=created_at+interval '301 seconds'", "UPDATE oidc_returns SET phase='failed'", "UPDATE oidc_returns SET issuer='example'",
		"UPDATE email_sign_ins SET email_key=' '", "UPDATE email_sign_ins SET email=''", "UPDATE email_sign_ins SET token_hash='x'", "UPDATE email_sign_ins SET expires_at=created_at", "UPDATE email_sign_ins SET account_id=NULL", "UPDATE email_sign_ins SET proposed_id=gen_random_uuid()", "UPDATE email_sign_ins SET account_id=gen_random_uuid()",
		"UPDATE credential_authorizations SET operation='other'",
		"UPDATE credential_authorizations SET stage='challenge'",
		"UPDATE credential_authorizations SET expires_at=created_at",
		"UPDATE credential_authorizations SET failed_attempts=-1",
		"UPDATE credential_authorizations SET binding='x'",
		"UPDATE credential_authorizations SET session_id=gen_random_uuid()",
		"UPDATE credential_authorizations SET key_version=' '",
		"UPDATE account_deletions SET completed_at=requested_at-interval '1 second'", "UPDATE api_keys SET name=' '", "UPDATE api_keys SET scope=''", "UPDATE api_keys SET token_hash='x'", "UPDATE api_keys SET account_id=gen_random_uuid()", "UPDATE api_keys SET expires_at=created_at", "INSERT INTO api_keys (id,account_id,name,scope,token_hash,created_at,updated_at) SELECT gen_random_uuid(),account_id,name,scope,token_hash,created_at,updated_at FROM api_keys",
		"UPDATE account_mail_tokens SET purpose='notice'", "UPDATE account_mail_tokens SET email_key=' '", "UPDATE account_mail_tokens SET token_hash='x'", "UPDATE account_mail_tokens SET expires_at=created_at", "UPDATE account_mail_tokens SET account_id=gen_random_uuid()", "INSERT INTO account_mail_tokens SELECT account_id,'password_reset',email_key,token_hash,created_at,expires_at FROM account_mail_tokens",
		"UPDATE oidc_identities SET issuer=''", "UPDATE oidc_identities SET subject=''", "INSERT INTO oidc_identities SELECT * FROM oidc_identities", "UPDATE oidc_identities SET account_id=gen_random_uuid()",
		"UPDATE oidc_attempts SET state_hash='x'", "UPDATE oidc_attempts SET browser_hash='x'", "UPDATE oidc_attempts SET nonce_hash='x'", "UPDATE oidc_attempts SET kind='login'", "UPDATE oidc_attempts SET account_id=NULL", "UPDATE oidc_attempts SET session_id=gen_random_uuid()", "UPDATE oidc_attempts SET verifier=NULL", "UPDATE oidc_attempts SET method='apple', verifier=NULL", "UPDATE oidc_attempts SET expires_at=created_at+interval '301 seconds'",
		"UPDATE passkey_credentials SET credential_id=''", "UPDATE passkey_credentials SET public_key=''", "UPDATE passkey_credentials SET account_id=gen_random_uuid()", "UPDATE passkey_credentials SET sign_count=-1", "UPDATE passkey_credentials SET sign_count=4294967296", "UPDATE passkey_credentials SET aaguid='x'", "INSERT INTO passkey_credentials SELECT * FROM passkey_credentials",
		"UPDATE passkey_ceremonies SET kind='login'", "UPDATE passkey_ceremonies SET kind='other'", "UPDATE passkey_ceremonies SET origin=''", "UPDATE passkey_ceremonies SET rp_id=''", "UPDATE passkey_ceremonies SET browser_hash='x'", "UPDATE passkey_ceremonies SET account_id=NULL", "UPDATE passkey_ceremonies SET session_id=NULL", "UPDATE passkey_ceremonies SET session_id=gen_random_uuid()", "UPDATE passkey_ceremonies SET expires_at=created_at", "UPDATE passkey_ceremonies SET expires_at=created_at+interval '301 seconds'",
		"UPDATE totp_challenges SET challenge_hash='x'", "UPDATE totp_challenges SET password_digest='x'", "UPDATE totp_recovery_codes SET code_hash='x'", "UPDATE totp_enrollments SET session_id=NULL", "UPDATE totp_enrollments SET last_used_step=-1", "UPDATE totp_enrollments SET secret_ciphertext='x'", "UPDATE totp_enrollments SET key_version=''", "UPDATE accounts SET email=''", "UPDATE accounts SET email_key=''", "UPDATE sessions SET csrf_hash='x'", "UPDATE sessions SET token_hash='x'", "UPDATE sessions SET account_id=gen_random_uuid()",
	} {
		if _, err := pool.Exec(ctx, stmt); err == nil {
			t.Error("missing constraint", stmt)
		}
	}
}

// Use the RFC 4226 secret and counters with an independently sealed fixture.
func TestImportedFactor(t *testing.T) {
	pool := database(t)
	ctx := t.Context()
	cfg := config(NewPostgres(pool))
	cfg.Clock.(*clock).now = time.Unix(60, 0)
	keys := testKeys()
	old := make([]byte, 32)
	old[0] = 1
	available := true
	keys.Key = func(v string) []byte {
		if v == "previous" && available {
			return old
		}
		return testKeys().Key(v)
	}
	s, err := NewWithTOTP(cfg, keys)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	block, err := aes.NewCipher(old)
	must(t, err)
	box, err := cipher.NewGCM(block)
	must(t, err)
	nonce := make([]byte, 12)
	sealed := box.Seal(nil, nonce, []byte("12345678901234567890"), g.Account.ID[:])
	blob := append(nonce, sealed...)
	eid := uuid.New()
	_, err = pool.Exec(ctx, `INSERT INTO totp_enrollments(id,account_id,key_version,secret_ciphertext,pending_expires_at,confirmed_at,last_used_step,created_at,updated_at)
 VALUES($1,$2,'previous',$3,to_timestamp(600),to_timestamp(30),1,to_timestamp(1),to_timestamp(30))`, eid, g.Account.ID, blob)
	must(t, err)
	unused := sha256.Sum256([]byte("01123abcde"))
	spent := sha256.Sum256([]byte("12345abcde"))
	_, err = pool.Exec(ctx, `INSERT INTO totp_recovery_codes(id,enrollment_id,code_hash,used_at,created_at,updated_at)
 VALUES(gen_random_uuid(),$1,$2,NULL,now(),now()),(gen_random_uuid(),$1,$3,now(),now(),now())`, eid, unused[:], spent[:])
	must(t, err)
	h := challengeFor(t, s)
	for _, p := range []Proof{{TOTPCode: "287082"}, {RecoveryCode: "12345-ABCDE"}} {
		_, err = s.CompleteLogin(ctx, h, p)
		expectError(t, err, ErrUnauthorized)
	}
	available = false
	for range 5 {
		_, err = s.CompleteLogin(ctx, h, Proof{TOTPCode: "359152"})
		expectError(t, err, ErrUnauthorized)
	}
	available = true
	_, err = s.CompleteLogin(ctx, h, Proof{TOTPCode: "359152"})
	must(t, err)
	_, err = s.CompleteLogin(ctx, challengeFor(t, s), Proof{RecoveryCode: "OiL23 - ABCDE"})
	must(t, err)
	h = challengeFor(t, s)
	for _, invalid := range [][]byte{append(nonce, box.Seal(nil, nonce, []byte("12345678901234567890"), make([]byte, 16))...), make([]byte, 48)} {
		_, err = pool.Exec(ctx, "UPDATE totp_enrollments SET secret_ciphertext=$1", invalid)
		must(t, err)
		_, err = s.CompleteLogin(ctx, h, Proof{TOTPCode: "969429"})
		expectError(t, err, ErrUnauthorized)
	}
}

func TestAtomicFactors(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	s, err := NewWithTOTP(cfg, testKeys())
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	pending, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	must(t, err)
	codes, err := s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, pending.URI, cfg.Clock.Now()))
	must(t, err)
	h := challengeFor(t, s)
	proof := Proof{RecoveryCode: codes.Codes[0]}
	_, err = pool.Exec(ctx, "ALTER TABLE sessions ADD CONSTRAINT refuse_insert CHECK(false) NOT VALID")
	must(t, err)
	if _, err = s.CompleteLogin(ctx, h, proof); err == nil || errors.Is(err, ErrUnauthorized) {
		t.Fatal("expected insertion failure")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE sessions DROP CONSTRAINT refuse_insert")
	must(t, err)
	_, err = s.CompleteLogin(ctx, h, proof)
	must(t, err)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(time.Minute)
	for _, kind := range []string{"challenge", "step", "recovery"} {
		t.Run(kind, func(t *testing.T) {
			first, second := challengeFor(t, s), challengeFor(t, s)
			p := Proof{RecoveryCode: codes.Codes[1]}
			if kind == "step" {
				p = Proof{TOTPCode: authenticator(t, pending.URI, cfg.Clock.Now())}
			}
			q := p
			if kind == "challenge" {
				second = first
				p = Proof{RecoveryCode: codes.Codes[2]}
				q = Proof{RecoveryCode: codes.Codes[3]}
			}
			start := make(chan struct{})
			results := make(chan error, 2)
			run := func(ch string, proof Proof) { <-start; _, err := s.CompleteLogin(ctx, ch, proof); results <- err }
			go run(first, p)
			go run(second, q)
			close(start)
			a, b := <-results, <-results
			if a != nil {
				a, b = b, a
			}
			must(t, a)
			expectError(t, b, ErrUnauthorized)
		})
	}
}

func TestOIDCRaces(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	store := NewPostgres(pool).(OIDCStore)
	base, err := New(config(store))
	must(t, err)
	s, f := testProvider(t, base, "https://accounts.google.com")
	race := func(a, b func() error) {
		t.Helper()
		results := make(chan error, 2)
		go func() { results <- a() }()
		go func() { results <- b() }()
		first, second := <-results, <-results
		if first != nil {
			first, second = second, first
		}
		must(t, first)
		expectError(t, second, ErrUnauthorized)
	}
	start, err := s.StartOIDC(ctx, "demo")
	must(t, err)
	f.prepare(t, start.URL)
	finish := func() error {
		_, err := s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
		return err
	}
	race(finish, finish)
	redirect, err := s.WithOIDCReturn("/resume")
	must(t, err)
	var id uuid.UUID
	_, err = pool.Exec(ctx, "ALTER TABLE oidc_returns ADD CONSTRAINT refuse CHECK (false)")
	must(t, err)
	if _, _, err = redirect.startOIDC(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id); err == nil {
		t.Fatal("ignored return storage failure")
	}
	var clean bool
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE oidc_attempts)").Scan(&clean))
	if !clean {
		t.Fatal("attempt survived failed start")
	}
	_, err = pool.Exec(ctx, "ALTER TABLE oidc_returns DROP CONSTRAINT refuse")
	must(t, err)
	trip, _, err := redirect.startOIDC(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id)
	must(t, err)
	f.prepare(t, trip.URL)
	state := f.params.Get("state")
	_, err = s.CompleteOIDC(ctx, "demo", trip.Browser, state, "approved")
	expectError(t, err, ErrUnauthorized)
	claim := func() error {
		_, _, err := redirect.completeOIDC(ctx, "demo", trip.Browser, state, "approved", f.params)
		return err
	}
	race(claim, claim)
	if f.exchanges.Load() != 2 {
		t.Fatal("expected one exchange per attempt")
	}
	b, _ := session.Digest(trip.Browser)
	returns := store.(OIDCReturnStore)
	r, err := returns.FindReturn(ctx, id, b, s.cfg.Clock.Now())
	must(t, err)
	expectError(t, returns.FinishReturn(ctx, r, s.cfg.Clock.Now()), ErrUnauthorized)
	take := func() error { return returns.TakeReturn(ctx, r, s.cfg.Clock.Now()) }
	race(take, take)
	identity := Identity{f.config.Issuer, "another"}
	create := func(email string) func() error {
		return func() error {
			_, err := s.issue(ctx, false, Credential{Account: Account{uuid.New(), email}, EmailKey: email}, func(ctx context.Context, c Credential, g Session) error {
				return store.CreateIdentity(ctx, c, identity, c.Email, g)
			})
			return err
		}
	}
	race(create("one@example.org"), create("two@example.org"))
	var accounts, sessions int
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM accounts),(SELECT count(*) FROM sessions)").Scan(&accounts, &sessions))
	if accounts != 2 || sessions != 2 {
		t.Fatal("partial signup")
	}
	left, err := store.Owner(ctx, identity)
	must(t, err)
	right, err := store.Owner(ctx, Identity{f.config.Issuer, "person"})
	must(t, err)
	link := func(c Credential, subject string) func() error {
		t.Helper()
		var h []byte
		must(t, pool.QueryRow(ctx, "SELECT token_hash FROM sessions WHERE account_id=$1", c.ID).Scan(&h))
		state := sha256.Sum256(append(h, subject...))
		now := s.cfg.Clock.Now()
		verifier := "proof"
		a := OIDCAttempt{Kind: "link", State: state, Provider: "demo", Issuer: f.config.Issuer, ClientID: "client", RedirectURI: "redirect", Method: "S256", Verifier: &verifier, CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
		must(t, store.SaveAttempt(ctx, a, c, [32]byte(h), s.cfg.Clock, LinkOIDC, Authorization{MaxAge: time.Minute}))
		a, err := store.TakeAttempt(ctx, "demo", state, a.Browser, now)
		must(t, err)
		return func() error {
			return store.LinkIdentity(ctx, c, a, Identity{f.config.Issuer, subject}, "", s.cfg.Clock)
		}
	}
	race(link(left, "shared"), link(right, "shared"))
	for _, tc := range []struct {
		subject, sql string
		c            Credential
	}{
		{"revoked", "UPDATE sessions SET revoked_at=now() WHERE account_id=$1", left},
		{"deleted", "UPDATE accounts SET deleted_at=now() WHERE id=$1", right},
	} {
		attempt := link(tc.c, tc.subject)
		tx, err := pool.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, tc.sql, tc.c.ID)
		must(t, err)
		result := make(chan error, 1)
		go func() { result <- attempt() }()
		must(t, tx.Commit(ctx))
		expectError(t, <-result, ErrUnauthorized)
	}
	_, expiry, err := redirect.startOIDC(ctx, "demo", "", nil, "login", "", CredentialProof{}, &id)
	must(t, err)
	s.cfg.Clock.(*clock).now = expiry
	_, err = s.StartOIDC(ctx, "demo")
	must(t, err)
	must(t, pool.QueryRow(ctx, "SELECT NOT EXISTS(TABLE oidc_returns)").Scan(&clean))
	if !clean {
		t.Fatal("expired return survived pruning")
	}
}

func TestOIDCLastPasskey(t *testing.T) {
	ctx := t.Context()
	base, _, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, "https://accounts.google.com")
	g, err := f.login(t, s)
	must(t, err)
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))
	remove := func(s *Service) error {
		return s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{})
	}
	expectError(t, remove(base), ErrConflict)
	results := make(chan error, 2)
	for range 2 {
		go func() { results <- remove(s) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrUnauthorized)
	_, err = f.login(t, s)
	must(t, err)
}

type removalClock struct {
	before  time.Time
	expired atomic.Bool
}

func (c *removalClock) Now() time.Time {
	if c.expired.Load() {
		return c.before.Add(time.Second)
	}
	return c.before
}

func TestAppleExpiryDuringPasskeyRemoval(t *testing.T) {
	t.Parallel()
	base, pool, _, _ := passkeySetup(t)
	s, f := testProvider(t, base, appleIssuer)
	clock := &removalClock{before: s.cfg.Clock.Now().Add(180*24*time.Hour - time.Second)}
	s.cfg.Clock = clock
	f.clock = clock
	g, err := f.login(t, s)
	must(t, err)
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM accounts WHERE id=$1 FOR UPDATE", g.Account.ID)
	must(t, err)
	result := make(chan error, 1)
	go func() { result <- s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}) }()
	for waiting := false; !waiting; {
		must(t, pool.QueryRow(ctx, `SELECT EXISTS (
 SELECT FROM pg_stat_activity WHERE datname=current_database()
 AND $1 = ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting))
	}
	clock.expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-result, ErrConflict)
	page, err := s.AccountSignInMethods(ctx, g.Token, 1, "")
	must(t, err)
	if len(s.SignInMethods().Providers) != 0 || len(page.Identities.Items) != 1 || page.Identities.Items[0].Provider == nil || !page.Identities.Items[0].Removable {
		t.Fatal("expired provider with passkey fallback")
	}
	keys, _, err := s.ListPasskeys(ctx, g.Token, 1, "")
	must(t, err)
	if len(keys) != 1 || keys[0].ID != encodeID(key.id) {
		t.Fatal("lost the last passkey")
	}
}

func TestMailSnapshots(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	b := new(mailbox)
	mc := b.config(ctx)
	var work func(context.Context)
	mc.Submit = func(f func(context.Context)) bool { work = f; return true }
	s, err := NewWithMail(cfg, mc)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	must(t, s.Logout(ctx, g.Token, g.CSRF))
	work(ctx)
	if len(b.messages) != 0 {
		t.Fatal("issued after logout")
	}
	g, err = s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	work(ctx)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	work(ctx)
	link := b.take(t, Confirmation, factorEmail)
	digest := sha256.Sum256([]byte(link.Token))
	store := cfg.Store.(MailStore)
	c, err := store.MailCandidate(ctx, digest, Confirmation, cfg.Clock.Now())
	must(t, err)
	redeem := func() error { return store.RedeemMail(ctx, c, digest, Confirmation, "", cfg.Clock) }
	_, err = pool.Exec(ctx, "UPDATE accounts SET email='other@example.org',email_key='other@example.org'")
	must(t, err)
	expectError(t, redeem(), ErrUnauthorized)
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
	_, err = pool.Exec(ctx, "UPDATE accounts SET email=$1,email_key=$1,deleted_at=now()", factorEmail)
	must(t, err)
	expectError(t, redeem(), ErrUnauthorized)
	expectError(t, s.ConfirmEmail(ctx, link.Token), ErrInvalid)
}

func TestMailMigrationCollision(t *testing.T) {
	pool := databaseAt(t, 20261227111927)
	_, err := pool.Exec(t.Context(), "CREATE TABLE account_mail_tokens (id int)")
	must(t, err)
	if Migrate(t.Context(), pool) == nil {
		t.Fatal("adopted unrelated mail table")
	}
}

func TestStoredAPIKeys(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261227114539)
	_, err := pool.Exec(ctx, "CREATE TABLE api_keys(id int)")
	must(t, err)
	if Migrate(ctx, pool) == nil {
		t.Fatal("adopted existing table")
	}
	_, err = pool.Exec(ctx, "DROP TABLE api_keys")
	must(t, err)
	must(t, Migrate(ctx, pool))
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	cfg := keyPolicy()
	cfg.Limit = 2
	s, err := base.WithAPIKeys(cfg)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	other, err := s.Signup(ctx, "another@example.org", factorPassword)
	must(t, err)
	_, err = pool.Exec(ctx, "UPDATE accounts SET password_hash=NULL WHERE id=$1", g.Account.ID)
	must(t, err)
	id := uuid.MustParse("54e54171-64ac-4739-a5b1-bb88ee9a78a3")
	bearer := "wl_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	digest := sha256.Sum256([]byte(bearer))
	now := s.cfg.Clock.Now()
	_, err = pool.Exec(ctx, "INSERT INTO api_keys(id,account_id,name,scope,token_hash,created_at,updated_at) VALUES ($1,$2,'import','write',$3,$4,$4)", id, g.Account.ID, digest[:], now)
	must(t, err)
	must(t, s.RevokeAPIKey(ctx, other.Token, other.CSRF, id))
	foreign, _, err := s.ListAPIKeys(ctx, other.Token, 1, "")
	must(t, err)
	if len(foreign) != 0 {
		t.Fatal("foreign key visible")
	}
	for _, perm := range []string{"read", "write"} {
		p, err := s.VerifyAPIKey(ctx, bearer, "mcp", perm)
		must(t, err)
		if p.KeyID != id || p.Account != g.Account {
			t.Fatal("imported identity")
		}
	}
	_, err = s.VerifyAPIKey(ctx, bearer, "browser", "read")
	expectError(t, err, ErrUnauthorized)
	keys, _, err := s.ListAPIKeys(ctx, g.Token, 1, "")
	must(t, err)
	if len(keys) != 1 || keys[0].Name != "import" || keys[0].ExpiresAt != nil || keys[0].LastUsedAt == nil || !keys[0].LastUsedAt.Equal(now) {
		t.Fatal("imported metadata")
	}
	type result struct {
		k   APIKeyGrant
		err error
	}
	results := make(chan result, 2)
	create := func() {
		k, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
		results <- result{k, err}
	}
	go create()
	go create()
	a, b := <-results, <-results
	if a.err != nil {
		a, b = b, a
	}
	must(t, a.err)
	expectError(t, b.err, ErrConflict)
	var stored []byte
	must(t, pool.QueryRow(ctx, "SELECT token_hash FROM api_keys WHERE id=$1", a.k.Key.ID).Scan(&stored))
	if [32]byte(stored) != sha256.Sum256([]byte(a.k.Secret())) {
		t.Fatal("digest mismatch")
	}
	first, next, err := s.ListAPIKeys(ctx, g.Token, 1, "")
	must(t, err)
	last, end, err := s.ListAPIKeys(ctx, g.Token, 1, next)
	must(t, err)
	if len(first) != 1 || next == "" || len(last) != 1 || end != "" || first[0].ID == last[0].ID {
		t.Fatal("pagination")
	}
	must(t, s.RevokeAPIKey(ctx, g.Token, g.CSRF, id))
	_, err = s.VerifyAPIKey(ctx, bearer, "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	must(t, RevokeAccountAPIKeys(ctx, tx, g.Account.ID, now))
	go create()
	must(t, tx.Commit(ctx))
	fresh := <-results
	must(t, fresh.err)
	_, err = s.VerifyAPIKey(ctx, a.k.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
	_, err = s.VerifyAPIKey(ctx, fresh.k.Secret(), "mcp", "read")
	must(t, err)
	_, err = pool.Exec(ctx, "UPDATE accounts SET deleted_at=$2 WHERE id=$1", g.Account.ID, now)
	must(t, err)
	_, err = s.VerifyAPIKey(ctx, fresh.k.Secret(), "mcp", "read")
	expectError(t, err, ErrUnauthorized)
}

type snapshotClock func() time.Time

func (c snapshotClock) Now() time.Time { return c() }

func TestAPIKeyRevocationSnapshot(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	c, h, err := s.authorize(ctx, g.Token, &g.CSRF)
	must(t, err)
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	now := s.cfg.Clock.Now()
	// SaveAPIKey reads the clock while holding the account and session locks.
	// Establish the operator's snapshot then, before the insert commits.
	clock := snapshotClock(func() time.Time {
		_, err := tx.Exec(ctx, "SELECT 1")
		must(t, err)
		return now
	})
	key := APIKey{ID: uuid.New(), Name: "demo", Scope: "read", CreatedAt: now}
	must(t, s.cfg.Store.(APIKeyStore).SaveAPIKey(ctx, c, h, clock, key, [32]byte{}, 1, Authorization{MaxAge: time.Minute}))
	err = RevokeAccountAPIKeys(ctx, tx, c.ID, now)
	var failure *pgconn.PgError
	if !errors.As(err, &failure) || failure.Code != "40001" {
		t.Fatalf("expected serialization failure, got %v", err)
	}
	must(t, tx.Rollback(ctx))
	must(t, pgx.BeginFunc(ctx, pool, func(retry pgx.Tx) error {
		return RevokeAccountAPIKeys(ctx, retry, c.ID, now)
	}))
	var revoked bool
	must(t, pool.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM api_keys WHERE id=$1", key.ID).Scan(&revoked))
	if !revoked {
		t.Fatal("retry missed the issued key")
	}
}

// legacySignup reproduces the two inserts made before sign-in markers.
func legacySignup(t *testing.T, pool *pgxpool.Pool, s *Service) Grant {
	t.Helper()
	now := s.cfg.Clock.Now()
	g := Grant{Account: Account{uuid.New(), factorEmail}, Token: session.New(), CSRF: session.New(), ExpiresAt: now.Add(time.Hour)}
	q := db.New(pool)
	hash := password.Hash(factorPassword)
	_, err := q.CreateAccount(t.Context(), db.CreateAccountParams{ID: g.Account.ID, Email: factorEmail, EmailKey: factorEmail, PasswordHash: &hash, CreatedAt: now})
	must(t, err)
	token, _ := session.Digest(g.Token)
	csrf, _ := session.Digest(g.CSRF)
	must(t, q.CreateSession(t.Context(), db.CreateSessionParams{ID: uuid.New(), AccountID: g.Account.ID, TokenHash: token[:], CsrfHash: csrf[:], CreatedAt: now, ExpiresAt: g.ExpiresAt}))
	return g
}

func TestAuthorizationUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := databaseAt(t, 20261227173200)
	s, err := NewWithTOTP(config(NewPostgres(pool)), testKeys())
	must(t, err)
	g := legacySignup(t, pool, s)
	for _, kind := range []string{"TABLE credential_authorizations", "SCHEMA accounts_go_credential_authorizations_rollback"} {
		create := "CREATE " + kind
		if kind[0] == 'T' {
			create += "(id int)"
		}
		_, err = pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	_, err = s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{})
	expectError(t, err, ErrFreshAuthenticationRequired)
	setup, err := s.BeginTOTP(ctx, g.Token, g.CSRF, CredentialProof{Password: factorPassword})
	must(t, err)
	for range 15 {
		must(t, Rollback(ctx, pool))
	}
	must(t, Migrate(ctx, pool))
	_, err = s.ConfirmTOTP(ctx, g.Token, g.CSRF, authenticator(t, setup.URI, s.cfg.Clock.Now()))
	must(t, err)
}

func TestIdentityEmailUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261227215002)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	_, err = pool.Exec(ctx, "INSERT INTO oidc_identities VALUES ('old','person',$1,$2)", g.Account.ID, s.cfg.Clock.Now())
	must(t, err)
	for _, kind := range []string{"TABLE oidc_identity_emails", "SCHEMA accounts_go_identity_emails_rollback"} {
		create := "CREATE " + kind
		if kind[0] == 'T' {
			create += "(id int)"
		}
		_, err = pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	page, err := s.AccountSignInMethods(ctx, g.Token, 64, "")
	must(t, err)
	if len(page.Identities.Items) != 1 || page.Identities.Items[0].Email != nil || page.Identities.Items[0].Provider != nil {
		t.Fatal("backfilled legacy link")
	}
	const insertEmail = "INSERT INTO oidc_identity_emails VALUES (gen_random_uuid(),'old','person','old@example.org',now(),now())"
	_, err = pool.Exec(ctx, insertEmail)
	must(t, err)
	_, err = pool.Exec(ctx, insertEmail)
	var duplicate *pgconn.PgError
	if !errors.As(err, &duplicate) || duplicate.Code != "23505" {
		t.Fatal("duplicate email row", err)
	}
	s.cfg.Clock.(*clock).now = g.ExpiresAt
	_, err = s.AccountSignInMethods(ctx, g.Token, 64, "")
	expectError(t, err, ErrUnauthorized)
}

func TestProfileUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261228002200)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := base.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	for _, kind := range []string{"TABLE account_profiles", "SCHEMA accounts_go_account_profiles_rollback"} {
		create := "CREATE " + kind
		if kind[0] == 'T' {
			create += "(id int)"
		}
		_, err = pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	s, err := base.WithProfiles(selfOnly)
	must(t, err)
	p, err := s.Profile(ctx, g.Token)
	must(t, err)
	if p.DisplayName != nil || p.PictureVersion != nil || p.Label() != factorEmail {
		t.Fatal("backfill")
	}
	name := "  Ada "
	photo := testPNG(t)
	results := make(chan error, 2)
	go func() {
		_, err := s.UpdateProfile(ctx, g.Token, g.CSRF, ProfileUpdate{SetDisplayName: true, DisplayName: &name, SetFirstName: true, FirstName: new("Augusta")})
		results <- err
	}()
	go func() {
		_, err := s.PutPicture(ctx, g.Token, g.CSRF, "image/png", bytes.NewReader(photo))
		results <- err
	}()
	must(t, <-results)
	must(t, <-results)
	p, err = s.Profile(ctx, g.Token)
	must(t, err)
	if p.Label() != "Ada" || p.PictureVersion == nil || p.PictureVersion.Version() != 7 {
		t.Fatal("lost edit")
	}
	data, err := s.Picture(ctx, g.Token, p.ID, *p.PictureVersion)
	must(t, err)
	upload := &logoutReader{Reader: bytes.NewReader(photo), logout: func() { must(t, s.Logout(ctx, g.Token, g.CSRF)) }}
	_, err = s.PutPicture(ctx, g.Token, g.CSRF, "image/png", upload)
	expectError(t, err, ErrUnauthorized)
	export, err := s.ExportProfile(ctx, p.ID)
	must(t, err)
	if *export.FirstName != "Augusta" || *export.DisplayName != "Ada" || !bytes.Equal(export.JPEG, data) {
		t.Fatal("inconsistent export")
	}
	_, err = s.profiles.ReadPicture(ctx, p.ID, *p.PictureVersion)
	must(t, err)
}

type logoutReader struct {
	*bytes.Reader
	logout func()
}

func (r *logoutReader) Read(b []byte) (int, error) {
	if r.logout != nil {
		r.logout()
		r.logout = nil
	}
	return r.Reader.Read(b)
}

func TestReturnUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := databaseAt(t, 20261228134532)
	var err error
	// Goose commits each successful migration, so test collisions in migration order.
	for _, kind := range []string{
		"TABLE oidc_returns",
		"TABLE oidc_returns_expiry_idx",
		"SCHEMA accounts_go_oidc_returns_rollback",
		"TABLE microsoft_identity_imports",
		"TABLE microsoft_identity_imports_account_idx",
		"SCHEMA accounts_go_microsoft_identity_imports_rollback",
		"TABLE invitations",
		"TABLE invitation_acceptances",
		"TABLE invitation_flows_expiry_idx",
		"SCHEMA accounts_go_invitations_rollback",
		"TABLE apple_refresh_tokens",
		"TABLE apple_refresh_tokens_account_idx",
		"SCHEMA accounts_go_apple_tokens_rollback",
		"SCHEMA accounts_go_profile_seed_rollback",
	} {
		create := "CREATE " + kind
		if kind[0] == 'T' {
			create += "(id int)"
		}
		_, err = pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
}

func TestInvalidSchema(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"_x", "1x", "Public", " x", "x ", "x.y", "x'", "x;", "ö", "pg_temp", "pg_catalog", "information_schema", "ag_rb_x", "accounts_go_rollback", "accounts_go_mail_rollback", "select", "table", "where", "rollback", strings.Repeat("x", 43)} {
		t.Run(name, func(t *testing.T) {
			c := PostgresConfig{Schema: name}
			ctx := t.Context()
			_, err := c.NewPostgres(nil)
			if err == nil || c.Migrate(ctx, nil) == nil || c.Rollback(ctx, nil) == nil || c.RevokeAccountAPIKeys(ctx, nil, uuid.Nil, time.Time{}) == nil {
				t.Fatal("accepted schema")
			}
		})
	}
}

func servingPool(t *testing.T, owner *pgxpool.Pool, schema string) *pgxpool.Pool {
	t.Helper()
	ctx := t.Context()
	role := "app_" + uuid.NewString()[:8]
	grants, err := os.ReadFile("docs/serve.sql")
	must(t, err)
	_, err = owner.Exec(ctx, "CREATE ROLE "+role)
	must(t, err)
	t.Cleanup(func() {
		_, err := owner.Exec(context.Background(), "DROP OWNED BY "+role+"; DROP ROLE "+role)
		must(t, err)
	})
	_, err = owner.Exec(ctx, strings.NewReplacer("accounts_app", role, "accounts_go.", schema+".", "SCHEMA accounts_go", "SCHEMA "+schema).Replace(string(grants)))
	must(t, err)
	cfg := owner.Config()
	cfg.ConnConfig.RuntimeParams["search_path"] = "pg_catalog, public"
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE "+role)
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func denied(t *testing.T, pool *pgxpool.Pool, stmt string) {
	t.Helper()
	_, err := pool.Exec(t.Context(), stmt)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("expected insufficient privilege for %s, got %v", stmt, err)
	}
}

func TestCoexistence(t *testing.T) {
	ctx := t.Context()
	pool := emptyDatabase(t)
	_, err := pool.Exec(ctx, "CREATE TABLE public.accounts(balance int); INSERT INTO public.accounts VALUES(7)")
	must(t, err)
	cfg := PostgresConfig{}
	other := PostgresConfig{Schema: "tenant_2"}
	for _, c := range []PostgresConfig{cfg, other, cfg, other} {
		must(t, c.Migrate(ctx, pool))
	}
	app := servingPool(t, pool, "accounts_go")
	var granted bool
	must(t, app.QueryRow(ctx, "SELECT has_table_privilege('accounts_go.apple_refresh_tokens','SELECT') AND has_table_privilege('accounts_go.apple_refresh_tokens','INSERT') AND has_table_privilege('accounts_go.apple_refresh_tokens','UPDATE') AND has_table_privilege('accounts_go.apple_refresh_tokens','DELETE')").Scan(&granted))
	if !granted {
		t.Fatal("missing Apple grants")
	}
	var role string
	must(t, app.QueryRow(ctx, "SELECT current_user").Scan(&role))
	_, err = pool.Exec(ctx, "GRANT SELECT, UPDATE ON public.accounts TO "+pgx.Identifier{role}.Sanitize())
	must(t, err)
	denied(t, app, "CREATE TABLE accounts_go.extra(id int)")
	denied(t, app, "TABLE accounts_go.accounts_go_version")
	store, err := cfg.NewPostgres(app)
	must(t, err)
	base, err := New(config(store))
	must(t, err)
	s, err := base.WithAPIKeys(keyPolicy())
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	_, err = s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	current, err := s.Current(ctx, g.Token)
	must(t, err)
	if current != g.Account {
		t.Fatal("wrong session")
	}
	checkServingFlows(t, store, g)
	importID, err := uuid.NewV7()
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO accounts_go.microsoft_identity_imports(id,account_id,client_id,subject,linked_at,created_at,updated_at) VALUES($1,$2,'app','person',now(),now(),now())`, importID, g.Account.ID)
	must(t, err)
	ms, f := testProvider(t, base, tenantIssuer("common"))
	imported, err := f.login(t, ms)
	must(t, err)
	if imported.Account.ID != g.Account.ID {
		t.Fatal("wrong schema for imported identity")
	}
	second, err := other.NewPostgres(pool)
	must(t, err)
	_, err = second.Find(ctx, factorEmail)
	expectError(t, err, ErrUnauthorized)
	service, err := New(config(second))
	must(t, err)
	independent, err := service.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	if independent.Account.ID == current.ID {
		t.Fatal("shared signup")
	}
	k, err := s.CreateAPIKey(ctx, g.Token, g.CSRF, "demo", "read", nil, CredentialProof{})
	must(t, err)
	for _, commit := range []bool{false, true} {
		tx, err := app.Begin(ctx)
		must(t, err)
		_, err = tx.Exec(ctx, "UPDATE accounts SET balance=8")
		must(t, err)
		must(t, cfg.RevokeAccountAPIKeys(ctx, tx, current.ID, s.cfg.Clock.Now()))
		var path string
		must(t, tx.QueryRow(ctx, "SHOW search_path").Scan(&path))
		if path != "pg_catalog, public" {
			t.Fatal(path)
		}
		want := 7
		if commit {
			must(t, tx.Commit(ctx))
			want = 8
		} else {
			must(t, tx.Rollback(ctx))
		}
		var balance int
		must(t, pool.QueryRow(ctx, "SELECT balance FROM public.accounts").Scan(&balance))
		if balance != want {
			t.Fatal(balance)
		}
		_, err = s.VerifyAPIKey(ctx, k.Secret(), "mcp", "read")
		if commit {
			expectError(t, err, ErrUnauthorized)
		} else {
			must(t, err)
		}
	}
	for range 9 {
		must(t, cfg.Rollback(ctx, pool))
		must(t, other.Rollback(ctx, pool))
	}
	_, err = pool.Exec(ctx, "CREATE SCHEMA ag_rb_accounts_go_20261228154000")
	must(t, err)
	if cfg.Rollback(ctx, pool) == nil {
		t.Fatal("accepted rollback collision")
	}
	_, err = pool.Exec(ctx, "DROP SCHEMA ag_rb_accounts_go_20261228154000")
	must(t, err)
	must(t, cfg.Rollback(ctx, pool))
	denied(t, app, "TABLE ag_rb_accounts_go_20261229174612.account_profiles")
	denied(t, app, "TABLE ag_rb_accounts_go_20261229174612.oidc_returns")
	denied(t, app, "TABLE ag_rb_accounts_go_20261228154000.microsoft_identity_imports")
	must(t, other.Rollback(ctx, pool))
	must(t, cfg.Migrate(ctx, pool))
	var isolated bool
	must(t, pool.QueryRow(ctx, "SELECT to_regclass('tenant_2.microsoft_identity_imports') IS NULL AND to_regclass('ag_rb_tenant_2_20261228154000.microsoft_identity_imports') IS NOT NULL").Scan(&isolated))
	if !isolated {
		t.Fatal("restored another installation")
	}
	must(t, other.Migrate(ctx, pool))
	_, err = service.Current(ctx, independent.Token)
	must(t, err)
}

func TestEmailSignInSchemas(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := emptyDatabase(t)
	cfg := PostgresConfig{}
	must(t, cfg.Migrate(ctx, pool))
	store, err := cfg.NewPostgres(pool)
	must(t, err)
	checkEmailSignup(t, store, "alone@example.org")
	must(t, Migrate(ctx, pool))
	const email = "isolated@example.org"
	checkEmailSignup(t, store, email)
	_, err = NewPostgres(pool).Find(ctx, email)
	expectError(t, err, ErrUnauthorized)
}

func checkEmailSignup(t *testing.T, store Store, email string) {
	t.Helper()
	ctx := t.Context()
	base, err := New(config(store))
	must(t, err)
	box := new(mailbox)
	s := emailService(t, base, box)
	must(t, s.RequestEmailSignIn(ctx, email))
	link := box.take(t, EmailSignIn, email)
	g, err := s.ConfirmEmailSignIn(ctx, link.Token)
	must(t, err)
	c, err := store.Find(ctx, email)
	must(t, err)
	if c.Account != g.Account {
		t.Fatal("email account outside selected schema")
	}
}

func TestMove(t *testing.T) {
	ctx := t.Context()
	script, err := os.ReadFile("docs/move.sql")
	must(t, err)
	pool := database(t)
	public := PostgresConfig{Schema: "public"}
	must(t, public.Rollback(ctx, pool))
	must(t, public.Rollback(ctx, pool))
	must(t, public.Rollback(ctx, pool))
	must(t, Migrate(ctx, pool))
	must(t, public.Migrate(ctx, pool))
	legacy, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := legacy.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	explicit, err := public.NewPostgres(pool)
	must(t, err)
	_, err = explicit.Find(ctx, factorEmail)
	must(t, err)
	must(t, pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return public.RevokeAccountAPIKeys(ctx, tx, g.Account.ID, legacy.cfg.Clock.Now())
	}))
	_, err = pool.Exec(ctx, "CREATE TABLE public.app_ref(id uuid REFERENCES public.accounts); INSERT INTO public.app_ref SELECT id FROM public.accounts")
	must(t, err)
	app := servingPool(t, pool, "public")
	snapshot := func(name string) string {
		t.Helper()
		var result string
		must(t, pool.QueryRow(ctx, strings.ReplaceAll(`SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(v) ORDER BY id) FROM lib.accounts_go_version v),
 (SELECT jsonb_agg(oid ORDER BY oid) FROM pg_class WHERE relnamespace='lib'::regnamespace AND relname NOT LIKE 'app_ref%'),
 (SELECT jsonb_agg(jsonb_build_array(oid,conrelid,confrelid) ORDER BY oid) FROM pg_constraint WHERE contype='f'))::text`, "lib", name)).Scan(&result))
		return result
	}
	pair := mobileIssue(t, mobileService(t, legacy), g)
	pending := mobileCode(t, mobileService(t, legacy), g)
	before := snapshot("public")
	_, err = pool.Exec(ctx, string(script))
	must(t, err)
	cfg := PostgresConfig{}
	must(t, cfg.Migrate(ctx, pool))
	if snapshot("accounts_go") != before {
		t.Fatal("history, indexes or dependencies changed")
	}
	var role string
	must(t, app.QueryRow(ctx, "SELECT current_user").Scan(&role))
	_, err = pool.Exec(ctx, "GRANT USAGE ON SCHEMA accounts_go TO "+pgx.Identifier{role}.Sanitize())
	must(t, err)
	denied(t, app, "TABLE accounts_go.accounts_go_version")
	denied(t, app, "CREATE TABLE accounts_go.extra(id int)")
	store, err := cfg.NewPostgres(app)
	must(t, err)
	s, err := New(config(store))
	must(t, err)
	current, err := s.Current(ctx, g.Token)
	must(t, err)
	fresh, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	if current != g.Account || fresh.Account != g.Account {
		t.Fatal("changed identity")
	}
	enabled := mobileService(t, s)
	mobileCall(t, enabled, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 200, "", nil)
	mobileCall(t, enabled, "POST", mobileTokens, nil, pending, 200, "", nil)
	checkServingFlows(t, store, g)
	checkEmailSignup(t, store, "moved@example.org")
	_, err = app.Exec(ctx, "UPDATE accounts_go.accounts SET email=$1,email_key=$1 WHERE id=$2", "changed@example.org", g.Account.ID)
	must(t, err)
	_, err = store.Find(ctx, "changed@example.org")
	must(t, err)
}

func TestMoveRefusesConflict(t *testing.T) {
	for _, setup := range []string{"CREATE SCHEMA accounts_go", "ALTER TABLE public.accounts RENAME TO original; CREATE TABLE public.accounts(balance int)"} {
		t.Run(setup, func(t *testing.T) {
			pool := database(t)
			ctx := t.Context()
			script, err := os.ReadFile("docs/move.sql")
			must(t, err)
			conn, err := pool.Acquire(ctx)
			must(t, err)
			defer conn.Release()
			_, err = conn.Exec(ctx, setup)
			must(t, err)
			if _, err = conn.Exec(ctx, string(script)); err == nil {
				t.Fatal("accepted conflict")
			}
			_, err = conn.Exec(ctx, "ROLLBACK")
			must(t, err)
			var intact bool
			must(t, conn.QueryRow(ctx, "SELECT to_regclass('public.accounts') IS NOT NULL AND to_regclass('public.accounts_go_version') IS NOT NULL AND to_regclass('accounts_go.sessions') IS NULL").Scan(&intact))
			if !intact {
				t.Fatal("partial move")
			}
		})
	}
}

func checkServingFlows(t *testing.T, store Store, g Grant) {
	t.Helper()
	ctx := t.Context()
	base, err := NewWithTOTP(config(store), testKeys())
	must(t, err)
	s, err := base.WithProfiles(selfOnly)
	must(t, err)
	name := "Ada"
	_, err = s.SetDisplayName(ctx, g.Token, g.CSRF, &name)
	must(t, err)
	_, err = s.PutPicture(ctx, g.Token, g.CSRF, "image/png", bytes.NewReader(testPNG(t)))
	must(t, err)
	p, err := s.Profile(ctx, g.Token)
	must(t, err)
	if p.DisplayName == nil || *p.DisplayName != name || p.PictureVersion == nil {
		t.Fatal("profile did not persist")
	}
	picture, err := s.Picture(ctx, g.Token, g.Account.ID, *p.PictureVersion)
	must(t, err)
	if len(picture) == 0 {
		t.Fatal("empty picture")
	}

	checkServingOIDC(t, base, g)
	s, err = s.WithPasskeys(rpConfig())
	must(t, err)
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))
	login, err := assertion(t, s, key, 13, 1)()
	must(t, err)
	if login.Account.ID != g.Account.ID {
		t.Fatal("wrong passkey account")
	}
	must(t, s.RemovePasskey(ctx, g.Token, g.CSRF, encodeID(key.id), CredentialProof{}))
	checkServingDeletion(t, deleting(t, s))
	checkServingLink(t, store)
	checkMailFactors(t, store, "mail@example.org")
}

func checkServingDeletion(t *testing.T, s *Service) {
	t.Helper()
	ctx := t.Context()
	const email = "cleanup@example.org"
	g, err := s.Signup(ctx, email, factorPassword)
	must(t, err)
	key := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, key))
	start, err := s.BeginDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin)
	must(t, err)
	proof, err := s.FinishDeletionPasskey(ctx, g.Token, g.CSRF, rpOrigin, start.Browser, key.response(t, start.Options, 13, 1))
	must(t, err)
	must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Challenge: proof.Challenge})))
	must(t, s.RunPendingDeletions(ctx))
	replacement, err := s.Signup(ctx, email, factorPassword)
	must(t, err)
	if replacement.Account.ID == g.Account.ID {
		t.Fatal("cleanup retained the old account")
	}
}

func TestMoveMixedCaseOwner(t *testing.T) {
	ctx := t.Context()
	admin := emptyDatabase(t)
	cfg := admin.Config()
	role := pgx.Identifier{"Owner_" + uuid.NewString()[:8]}.Sanitize()
	dbName := pgx.Identifier{cfg.ConnConfig.Database}.Sanitize()
	_, err := admin.Exec(ctx, "CREATE ROLE "+role+"; GRANT "+role+" TO CURRENT_USER; GRANT CREATE ON DATABASE "+dbName+" TO "+role+"; GRANT CREATE ON SCHEMA public TO "+role)
	must(t, err)
	t.Cleanup(func() {
		_, err := admin.Exec(context.Background(), "DROP OWNED BY "+role+"; DROP ROLE "+role)
		must(t, err)
	})
	cfg.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+role)
		return err
	}
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	t.Cleanup(owner.Close)
	must(t, Migrate(ctx, owner))
	script, err := os.ReadFile("docs/move.sql")
	must(t, err)
	_, err = owner.Exec(ctx, string(script))
	must(t, err)
}

func TestMicrosoftImport(t *testing.T) {
	for _, factor := range []bool{false, true} {
		t.Run(fmt.Sprintf("factor=%t", factor), func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			pool := database(t)
			base, err := NewWithTOTP(config(NewPostgres(pool)), testKeys())
			must(t, err)
			original, err := base.Signup(ctx, factorEmail, factorPassword)
			must(t, err)
			s, f := testProvider(t, deleting(t, base), tenantIssuer("common"))
			s, err = s.WithSignInPolicy(SignInPolicy{DisableSignup: true})
			must(t, err)
			linked := s.cfg.Clock.Now().Add(-time.Hour)
			reserve := func(client, sub string) {
				t.Helper()
				id, err := uuid.NewV7()
				must(t, err)
				_, err = pool.Exec(ctx, `INSERT INTO microsoft_identity_imports(id,account_id,client_id,subject,email,linked_at,created_at,updated_at)
 VALUES ($1,$2,$3,$4,'original@example.org',$5,$6,$6)`, id, original.Account.ID, client, sub, linked, s.cfg.Clock.Now())
				must(t, err)
			}
			reserve("APP", "person")
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			reserve("app", "person")
			link, err := s.StartOIDCLink(ctx, "demo", original.Token, original.CSRF, CredentialProof{})
			must(t, err)
			f.prepare(t, link.URL)
			_, err = s.CompleteOIDC(ctx, "demo", link.Browser, f.params.Get("state"), "approved")
			expectError(t, err, ErrUnauthorized)
			delete(f.claims, "email")
			var g Grant
			deletion := DeletionProof{Password: factorPassword}
			if factor {
				codes := confirmForDeletion(t, s, original)
				deletion.Factor = Proof{RecoveryCode: codes.Codes[1]}
				challenge := func() string {
					t.Helper()
					_, err := f.login(t, s)
					var required *ChallengeRequired
					if !errors.As(err, &required) {
						t.Fatal("expected factor", err)
					}
					return required.Challenge
				}
				proof := Proof{RecoveryCode: codes.Codes[0]}
				expired := challenge()
				s.cfg.Clock.(*clock).now = s.cfg.Clock.Now().Add(5 * time.Minute)
				_, err = s.CompleteLogin(ctx, expired, proof)
				expectError(t, err, ErrUnauthorized)
				f.claims["tid"], f.claims["iss"] = personalTenant, tenantIssuer(personalTenant)
				old := challenge()
				f.claims["tid"], f.claims["iss"] = tenantID, tenantIssuer(tenantID)
				current := challenge()
				_, err = s.CompleteLogin(ctx, old, proof)
				expectError(t, err, ErrUnauthorized)
				_, err = base.CompleteLogin(ctx, current, proof)
				expectError(t, err, ErrUnauthorized)
				_, err = s.CompleteLogin(ctx, current, Proof{TOTPCode: "000000"})
				expectError(t, err, ErrUnauthorized)
				var before uuid.UUID
				must(t, pool.QueryRow(ctx, `SELECT account_id FROM microsoft_identity_imports WHERE challenge_id IS NOT NULL AND NOT EXISTS(TABLE oidc_identities)`).Scan(&before))
				if before != original.Account.ID {
					t.Fatal("wrong pending owner")
				}
				g, err = s.CompleteLogin(ctx, current, proof)
			} else {
				g, err = f.login(t, s)
			}
			must(t, err)
			if g.Account != original.Account {
				t.Fatal("changed owner")
			}
			var count, pending int
			must(t, pool.QueryRow(ctx, `SELECT count(*),(SELECT count(*) FROM microsoft_identity_imports WHERE client_id='app')
 FROM oidc_identities JOIN oidc_identity_emails USING(issuer,subject)
 WHERE account_id=$1 AND issuer=$2 AND subject='person' AND oidc_identities.created_at=$3 AND email='original@example.org'`, original.Account.ID, tenantIssuer(tenantID), linked).Scan(&count, &pending))
			if count != 1 || pending != 0 {
				t.Fatal("incomplete conversion", count, pending)
			}
			t.Logf("before %s after %s concrete links %d pending %d", original.Account.ID, g.Account.ID, count, pending)
			f.claims["tid"], f.claims["iss"] = personalTenant, tenantIssuer(personalTenant)
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			f.claims["tid"], f.claims["iss"] = tenantID, tenantIssuer(tenantID)
			reserve("app", "person")
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			f.claims["sub"] = "pending"
			reserve("app", "pending")
			if factor {
				_, err = f.login(t, s)
				var required *ChallengeRequired
				if !errors.As(err, &required) {
					t.Fatal(err)
				}
			}
			must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, deletion)))
			_, err = f.login(t, s)
			expectError(t, err, ErrUnauthorized)
			must(t, s.RunPendingDeletions(ctx))
			must(t, pool.QueryRow(ctx, "SELECT count(*) FROM microsoft_identity_imports").Scan(&pending))
			if pending != 0 {
				t.Fatal("retained imports")
			}
		})
	}
}

func TestEmailSignInUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261228002200)
	for _, kind := range []string{"TABLE email_sign_ins", "TABLE email_sign_ins_account", "TABLE email_sign_ins_expiry", "SCHEMA accounts_go_email_sign_ins_rollback"} {
		create := "CREATE " + kind
		if kind[0] == 'T' {
			create += "(id int)"
		}
		_, err := pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
}

func TestEmailSignInUpgradeAfterMicrosoftImports(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261228154000, 20261228140000)
	check := func(email, microsoft, returns bool) {
		t.Helper()
		var e, m, r bool
		must(t, pool.QueryRow(ctx, `SELECT to_regclass('public.email_sign_ins') IS NOT NULL,
			to_regclass('public.microsoft_identity_imports') IS NOT NULL,
			to_regclass('public.oidc_returns') IS NOT NULL`).Scan(&e, &m, &r))
		if e != email || m != microsoft || r != returns {
			t.Fatalf("email, Microsoft, OIDC tables present = %t %t %t, want %t %t %t", e, m, r, email, microsoft, returns)
		}
	}
	check(false, true, true)
	must(t, Migrate(ctx, pool))
	check(true, true, true)
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var versions []int64
	must(t, pool.QueryRow(ctx, `SELECT ARRAY(
		SELECT version_id FROM public.accounts_go_version ORDER BY id DESC LIMIT 3
	)`).Scan(&versions))
	if want := []int64{20261228140000, 20261228154000, 20261228135800}; !slices.Equal(versions, want) {
		t.Fatalf("rollback order = %v, want %v", versions, want)
	}
	must(t, Rollback(ctx, pool))
	check(false, true, true)
	must(t, Rollback(ctx, pool))
	check(false, false, true)
	must(t, Rollback(ctx, pool))
	check(false, false, false)
	must(t, Migrate(ctx, pool))
	check(true, true, true)
}

func TestEmailProposalDuringSignup(t *testing.T) {
	t.Parallel()
	pool := database(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	store := postgresStore{pool, db.Public}
	clock := config(store).Clock
	now := clock.Now()
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(t.Context()) }()
	owner := uuid.New()
	n, err := db.New(tx).CreateEmailAccount(ctx, db.CreateEmailAccountParams{
		ID: owner, Email: factorEmail, EmailKey: factorEmail, CreatedAt: now,
	})
	must(t, err)
	if n != 1 {
		t.Fatal("address already taken")
	}
	target := EmailSignInTarget{Account{uuid.New(), factorEmail}, factorEmail, true}
	link := MailLink{Purpose: EmailSignIn, Digest: [32]byte{1}, CreatedAt: now, ExpiresAt: now.Add(time.Minute)}
	result := make(chan error, 1)
	go func() { result <- store.IssueEmailSignIn(ctx, target, uuid.New(), link, clock) }()
	// Keep the claim open until the issuing transaction waits for it.
	for {
		select {
		case err := <-result:
			t.Fatalf("issuance finished before the claim committed: %v", err)
		default:
		}
		var waiting bool
		const blocked = "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))"
		must(t, pool.QueryRow(ctx, blocked, tx.Conn().PgConn().PID()).Scan(&waiting))
		if waiting {
			break
		}
	}
	must(t, tx.Commit(ctx))
	issueErr := <-result
	_, err = pool.Exec(ctx, "UPDATE accounts SET email=$2,email_key=$2 WHERE id=$1", owner, "moved@example.org")
	must(t, err)
	_, err = store.EmailSignInCandidate(ctx, link.Digest, now)
	expectError(t, err, ErrUnauthorized)
	expectError(t, issueErr, ErrUnauthorized)
}

func TestInvitationExpiryUnderLock(t *testing.T) {
	s, pool, g := invitationSetup(t)
	clock := &removalClock{before: s.cfg.Clock.Now()}
	s.cfg.Clock = clock
	v := invitationInput(s)
	v.ExpiresAt = clock.before.Add(time.Second)
	input := handLink(t, s, g, v)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM invitations FOR UPDATE")
	must(t, err)
	result := make(chan error, 1)
	go func() { result <- s.AcceptInvitation(ctx, g.Token, g.CSRF, input) }()
	for waiting := false; !waiting; {
		must(t, pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting))
	}
	clock.expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-result, ErrInvitationExpired)
	var intact bool
	must(t, pool.QueryRow(ctx, "SELECT uses=0 AND NOT EXISTS(TABLE grants) FROM invitations").Scan(&intact))
	if !intact {
		t.Fatal("spent expired invitation")
	}
}

func TestInvitationUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := databaseAt(t, 20261228154000)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	must(t, Migrate(ctx, pool))
	s, err = s.WithInvitations(invitationPolicy())
	must(t, err)
	input := handLink(t, s, g, invitationInput(s))
	var stored bool
	must(t, pool.QueryRow(ctx, "SELECT strpos(to_json(invitations)::text,$1)=0 FROM invitations", input.Token).Scan(&stored))
	if !stored {
		t.Fatal("stored invitation secret")
	}
	for range 9 {
		must(t, Rollback(ctx, pool))
	}
	must(t, Migrate(ctx, pool))
	preview, err := s.PreviewInvitation(ctx, g.Token, input)
	must(t, err)
	if preview.Status != "open" {
		t.Fatal("lost upgraded invitation")
	}
}

func TestScopedInvitationUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261228183904)
	_, err := pool.Exec(ctx, "CREATE TABLE grants(id uuid PRIMARY KEY,invitation_id uuid,account_id uuid,payload json)")
	must(t, err)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	policy := invitationPolicy()
	policy.Scoped = true
	s, err = s.WithInvitations(policy)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	// Only the previous release writes a row without the column.
	old, oldID := InvitedSignup{Token: session.New()}, uuid.Must(uuid.NewV7())
	digest, _ := session.Digest(old.Token)
	now := s.cfg.Clock.Now()
	_, err = pool.Exec(ctx, `INSERT INTO invitations(id,issuer_id,token_hash,delivery,inviter,purpose,payload,created_at,updated_at,expires_at,max_uses)
 VALUES($1,$2,$3,'link','Alex','Workshop','{}',$4,$4,$5,1)`, oldID, g.Account.ID, digest[:], now, now.Add(time.Hour))
	must(t, err)
	for _, kind := range []string{"INDEX invitations_scope_idx", "SCHEMA accounts_go_scoped_invitations_rollback"} {
		create := "CREATE " + kind
		if kind[0] == 'I' {
			create += " ON invitations(id)"
		}
		_, err = pool.Exec(ctx, create)
		must(t, err)
		if Migrate(ctx, pool) == nil {
			t.Fatal("adopted existing object", kind)
		}
		_, err = pool.Exec(ctx, "DROP "+kind)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	scope := "team"
	count := int32(2)
	v := invitationInput(s)
	v.Scope, v.MaxUses = &scope, &count
	scoped := handLink(t, s, g, v)
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, scoped))
	server, err := s.CreateServerInvitation(ctx, invitationInput(s))
	must(t, err)
	leaver, err := s.Signup(ctx, "leaver@example.org", factorPassword)
	must(t, err)
	left := handLink(t, s, leaver, v)
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var kept bool
	must(t, pool.QueryRow(ctx, "SELECT array_agg(id)=ARRAY[$1::uuid] FROM invitations", oldID).Scan(&kept))
	if !kept {
		t.Fatal("rollback kept rows the previous release cannot read")
	}
	// The previous release can erase an account while its rows are set aside.
	for _, stmt := range []string{"DELETE FROM credential_authorizations WHERE account_id=$1", "DELETE FROM sessions WHERE account_id=$1", "DELETE FROM accounts WHERE id=$1"} {
		_, err = pool.Exec(ctx, stmt, leaver.Account.ID)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	must(t, pool.QueryRow(ctx, "SELECT to_regnamespace('accounts_go_scoped_invitations_rollback') IS NULL AND (SELECT count(*) FROM invitations)=4 AND (SELECT count(*) FROM invitations WHERE issuer_id IS NULL)=2").Scan(&kept))
	if !kept {
		t.Fatal("restore lost an invitation")
	}
	member, err := s.Signup(ctx, "member@example.org", factorPassword)
	must(t, err)
	for _, input := range []InvitedSignup{old, scoped, linkToken(t, server), left} {
		must(t, s.AcceptInvitation(ctx, member.Token, member.CSRF, input))
	}
	must(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, scoped))
	expectError(t, s.AcceptInvitation(ctx, g.Token, g.CSRF, old), ErrInvitationExhausted)
}

func TestInvitationWriteFailures(t *testing.T) {
	ctx := t.Context()
	s, pool, g := invitationSetup(t)
	s, f := testProvider(t, s, "https://accounts.google.com")
	input := handLink(t, s, g, invitationInput(s))
	for _, tc := range []struct{ name, refuse, restore string }{
		{"account", "ALTER TABLE accounts ADD CONSTRAINT refuse CHECK (false) NOT VALID", "ALTER TABLE accounts DROP CONSTRAINT refuse"},
		{"identity", "ALTER TABLE oidc_identities ADD CONSTRAINT refuse CHECK (false) NOT VALID", "ALTER TABLE oidc_identities DROP CONSTRAINT refuse"},
		{"session", "ALTER TABLE sessions ADD CONSTRAINT refuse CHECK (false) NOT VALID", "ALTER TABLE sessions DROP CONSTRAINT refuse"},
		{"grant", "ALTER TABLE grants ADD CONSTRAINT refuse CHECK (false) NOT VALID", "ALTER TABLE grants DROP CONSTRAINT refuse"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := pool.Exec(ctx, tc.refuse)
			must(t, err)
			start, err := s.StartOIDCInvited(ctx, "demo", input)
			must(t, err)
			f.prepare(t, start.URL)
			grant, err := s.CompleteOIDC(ctx, "demo", start.Browser, f.params.Get("state"), "approved")
			if err == nil || grant.Token != "" {
				t.Fatal("failed write issued a session")
			}
			_, err = pool.Exec(ctx, tc.restore)
			must(t, err)
			var clean bool
			must(t, pool.QueryRow(ctx, `SELECT uses=0 AND (SELECT count(*) FROM accounts)=1 AND (SELECT count(*) FROM sessions)=1
 AND NOT EXISTS(TABLE oidc_identities) AND NOT EXISTS(TABLE invitation_acceptances) AND NOT EXISTS(TABLE grants) FROM invitations`).Scan(&clean))
			if !clean {
				t.Fatal("partial invited signup")
			}
		})
	}
}

func TestInvitationWithdrawalRace(t *testing.T) {
	for _, op := range []string{"revoke", "delete"} {
		t.Run(op, func(t *testing.T) {
			ctx := t.Context()
			base, pool, g := invitationSetup(t)
			s := deleting(t, base)
			member, err := s.Signup(ctx, "member@example.org", factorPassword)
			must(t, err)
			input := handLink(t, s, g, invitationInput(s))
			list, err := s.ListInvitations(ctx, g.Token, "open", 1, "")
			must(t, err)
			id := list.Items[0].Id
			ready := make(chan struct{})
			result := make(chan error, 1)
			go func() {
				<-ready
				result <- s.AcceptInvitation(ctx, member.Token, member.CSRF, input)
			}()
			close(ready)
			if op == "revoke" {
				must(t, s.RevokeInvitation(ctx, g.Token, g.CSRF, id))
			} else {
				must(t, accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
			}
			accepted := <-result
			var n int
			must(t, pool.QueryRow(ctx, `SELECT uses FROM invitations WHERE revoked_at IS NOT NULL AND uses=(SELECT count(*) FROM grants) AND uses=(SELECT count(*) FROM invitation_acceptances)`).Scan(&n))
			if n == 0 {
				expectError(t, accepted, ErrInvitationRevoked)
			} else {
				must(t, accepted)
			}
		})
	}
}

// Two owners of one organization must not both leave it.
func TestDeletionLastOwner(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, pool, g, _, b := linkSetup(t, func(ctx context.Context, tx pgx.Tx, id uuid.UUID) error {
		var org int
		if err := tx.QueryRow(ctx, "SELECT id FROM orgs WHERE id=1 FOR UPDATE").Scan(&org); err != nil {
			return err
		}
		var others int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM org_owners o JOIN public.accounts a ON a.id=o.account_id
 WHERE o.org_id=$1 AND a.id<>$2 AND a.deleted_at IS NULL`, org, id).Scan(&others); err != nil {
			return err
		}
		if others == 0 {
			return DeletionRefusal("last_owner")
		}
		return nil
	})
	second, err := s.Signup(ctx, "second@example.org", factorPassword)
	must(t, err)
	must(t, s.RequestEmailConfirmation(ctx, second.Token, second.CSRF))
	must(t, s.ConfirmEmail(ctx, b.take(t, Confirmation, second.Account.Email).Token))
	_, err = pool.Exec(ctx, "CREATE TABLE orgs(id int PRIMARY KEY); INSERT INTO orgs VALUES(1); CREATE TABLE org_owners AS SELECT 1 AS org_id, id AS account_id FROM accounts")
	must(t, err)
	links := []Message{requestLink(t, s, g, b, passwordProof), requestLink(t, s, second, b, passwordProof)}
	results := make(chan error, 2)
	for _, link := range links {
		go func() { results <- s.ConfirmAccountDeletion(ctx, link.Token) }()
	}
	won, lost := <-results, <-results
	if won != nil {
		won, lost = lost, won
	}
	must(t, won)
	expectError(t, lost, DeletionRefusal("last_owner"))
	var left, requests int
	must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM accounts WHERE deleted_at IS NULL),(SELECT count(*) FROM account_deletions)").Scan(&left, &requests))
	if left != 1 || requests != 1 {
		t.Fatal("wrong owners or requests", left, requests)
	}
}

func TestDeletionLinkRaces(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"replay", "withdraw", "replace"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			s, pool, g, _, b := linkSetup(t, nil)
			link := requestLink(t, s, g, b, passwordProof)
			confirm := func() error { return s.ConfirmAccountDeletion(ctx, link.Token) }
			other := map[string]func() error{
				"replay":   confirm,
				"withdraw": func() error { return s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF) },
				"replace": func() error {
					_, err := s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)
					return err
				},
			}[operation]
			confirmed, raced := make(chan error, 1), make(chan error, 1)
			go func() { confirmed <- confirm() }()
			go func() { raced <- other() }()
			confirmErr, otherErr := <-confirmed, <-raced
			if (confirmErr == nil) == (otherErr == nil) {
				t.Fatalf("both or neither won: %v, %v", confirmErr, otherErr)
			}
			disabled := confirmErr == nil || operation == "replay"
			switch {
			case confirmErr != nil:
				expectError(t, confirmErr, ErrInvalid)
			case operation == "replay":
				expectError(t, otherErr, ErrInvalid)
			default:
				expectError(t, otherErr, ErrUnauthorized)
			}
			var requests, access int
			must(t, pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM account_deletions),(SELECT count(*) FROM sessions WHERE revoked_at IS NULL)").Scan(&requests, &access))
			if want := map[bool][2]int{true: {1, 0}, false: {0, 1}}[disabled]; want != [2]int{requests, access} {
				t.Fatal("requests and live sessions", requests, access)
			}
		})
	}
}

func TestDeletionLinkExpiryUnderLock(t *testing.T) {
	t.Parallel()
	s, pool, g, _, b := linkSetup(t, nil)
	link := requestLink(t, s, g, b, passwordProof)
	var expired atomic.Bool
	s.cfg.Clock = snapshotClock(func() time.Time {
		if expired.Load() {
			return link.ExpiresAt
		}
		return link.EventTime
	})
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM accounts FOR UPDATE")
	must(t, err)
	result := make(chan error, 1)
	go func() { result <- s.ConfirmAccountDeletion(ctx, link.Token) }()
	for waiting := false; !waiting; {
		must(t, pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting))
	}
	expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-result, ErrInvalid)
	expired.Store(false)
	checkUntouched(t, s, pool, g)
}

func TestDeletionLinkUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261229000500)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	b := new(mailbox)
	s, err = deleting(t, s).WithMail(b.config(ctx))
	must(t, err)
	must(t, s.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
	confirmation := b.take(t, Confirmation, factorEmail)
	const backup = "accounts_go_deletion_links_rollback"
	exec := func(sql string) { t.Helper(); _, err := pool.Exec(ctx, sql); must(t, err) }
	exec("CREATE SCHEMA " + backup)
	if Migrate(ctx, pool) == nil {
		t.Fatal("adopted a foreign schema")
	}
	exec("DROP SCHEMA " + backup)
	must(t, Migrate(ctx, pool))
	// The link of the previous release still works.
	must(t, s.ConfirmEmail(ctx, confirmation.Token))
	link := requestLink(t, s, g, b, passwordProof)
	must(t, s.RequestPasswordReset(ctx, factorEmail))
	b.take(t, PasswordReset, factorEmail)
	rows := func(table string) string {
		t.Helper()
		var value string
		must(t, pool.QueryRow(ctx, "SELECT coalesce(jsonb_agg(to_jsonb(m) ORDER BY purpose),'[]')::text FROM "+table+" m").Scan(&value))
		return value
	}
	before := rows("account_mail_tokens")
	app := servingPool(t, pool, "public")

	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	var moved, private bool
	must(t, pool.QueryRow(ctx, `SELECT (SELECT array_agg(purpose) FROM accounts_go_deletion_links_rollback.account_mail_tokens)=ARRAY['deletion']
 AND (SELECT array_agg(purpose) FROM account_mail_tokens)=ARRAY['password_reset'],
 NOT EXISTS(SELECT FROM pg_constraint WHERE conrelid='accounts_go_deletion_links_rollback.account_mail_tokens'::regclass AND contype='f')
 AND (SELECT count(*) FROM pg_constraint WHERE conrelid='accounts_go_deletion_links_rollback.account_mail_tokens'::regclass AND contype IN ('p','u'))=2`).Scan(&moved, &private))
	if !moved || !private {
		t.Fatal("rollback copy", moved, private)
	}
	denied(t, app, "TABLE accounts_go_deletion_links_rollback.account_mail_tokens")
	denied(t, app, "TABLE accounts_go_mobile_rollback.mobile_tokens")
	denied(t, app, "TABLE accounts_go_mobile_rollback.mobile_authorizations")
	denied(t, app, "TABLE accounts_go_apple_tokens_rollback.apple_refresh_tokens")
	if _, err = pool.Exec(ctx, "UPDATE account_mail_tokens SET purpose='deletion'"); err == nil {
		t.Fatal("kept the new purpose")
	}
	if accepted(s.DeleteAccount(ctx, g.Token, g.CSRF, passwordProof)) == nil {
		t.Fatal("disabled the account without its link")
	}
	checkUntouched(t, s, pool, g)

	// A live row with the same digest blocks the restore as a whole.
	exec("CREATE TABLE held AS TABLE account_mail_tokens")
	exec("UPDATE account_mail_tokens SET token_hash=(SELECT token_hash FROM accounts_go_deletion_links_rollback.account_mail_tokens)")
	if Migrate(ctx, pool) == nil {
		t.Fatal("restored over a collision")
	}
	if rows(backup+".account_mail_tokens") == "[]" {
		t.Fatal("lost the rollback copy")
	}
	exec("UPDATE account_mail_tokens SET token_hash=(SELECT token_hash FROM held)")
	// The link of an account that the previous release erased must not block the upgrade.
	exec("INSERT INTO " + backup + ".account_mail_tokens VALUES(gen_random_uuid(),'deletion','gone@example.org',sha256('gone'),now(),now()+interval '1 hour')")
	must(t, Migrate(ctx, pool))
	must(t, Migrate(ctx, pool))
	_, err = app.Exec(ctx, "TABLE public.apple_refresh_tokens")
	must(t, err)
	if after := rows("account_mail_tokens"); after != before {
		t.Fatalf("restored %s, want %s", after, before)
	}
	must(t, pool.QueryRow(ctx, "SELECT to_regnamespace('accounts_go_deletion_links_rollback') IS NULL AND (SELECT bool_and(convalidated) FROM pg_constraint WHERE conrelid='account_mail_tokens'::regclass)").Scan(&moved))
	if !moved {
		t.Fatal("left the copy or an unvalidated constraint")
	}
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
}

// The serving role and a schema name of its own must both carry the link flow.
func checkServingLink(t *testing.T, store Store) {
	t.Helper()
	ctx := t.Context()
	const email = "link@example.org"
	base, err := New(config(store))
	must(t, err)
	b := new(mailbox)
	g, err := base.Signup(ctx, email, factorPassword)
	must(t, err)
	s := deleting(t, verifiedEmailService(t, base, g, b))
	requestLink(t, s, g, b, passwordProof)
	must(t, s.WithdrawAccountDeletion(ctx, g.Token, g.CSRF))
	link := requestLink(t, s, g, b, passwordProof)
	checkDeletionState(t, s, g, true, true)
	preview, err := s.PreviewAccountDeletion(ctx, link.Token)
	must(t, err)
	if preview.Email != email {
		t.Fatal("wrong account")
	}
	must(t, s.ConfirmAccountDeletion(ctx, link.Token))
	must(t, s.RunPendingDeletions(ctx))
	b.take(t, DeletionCompleted, email)
}

func TestSessionUseUpgrade(t *testing.T) {
	ctx := t.Context()
	pool := databaseAt(t, 20261229002500)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	_, err = pool.Exec(ctx, `INSERT INTO oidc_returns(id,state_hash,browser_hash,config_hash,provider_id,landing_path,kind,phase,created_at,updated_at,deadline,expires_at)
 VALUES(gen_random_uuid(),sha256('a'),sha256('b'),sha256('c'),'demo','/resume','login','pending',now(),now(),now()+interval '1 minute',now()+interval '1 minute');
 CREATE SCHEMA accounts_go_session_use_rollback`)
	must(t, err)
	if Migrate(ctx, pool) == nil {
		t.Fatal("accepted foreign rollback schema")
	}
	_, err = pool.Exec(ctx, "DROP SCHEMA accounts_go_session_use_rollback")
	must(t, err)
	must(t, Migrate(ctx, pool))
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	var unchanged bool
	must(t, pool.QueryRow(ctx, "SELECT last_used_at IS NULL AND NOT email_verified FROM sessions CROSS JOIN oidc_returns").Scan(&unchanged))
	if !unchanged {
		t.Fatal("upgrade invented activity or address proof")
	}
}

func TestIdleSessions(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	cfg.IdleTimeout = 10 * time.Minute
	cfg.Lifetime = 15 * time.Minute
	clock := cfg.Clock.(*clock)
	start := clock.now
	admit := true
	cfg.Admit = func(context.Context, Account) bool { return admit }
	s, err := New(cfg)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	unused, err := s.Login(ctx, factorEmail, factorPassword)
	must(t, err)
	clock.now = start.Add(cfg.IdleTimeout/100 - time.Microsecond)
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	clock.now = start.Add(cfg.IdleTimeout - time.Microsecond)
	_, err = s.CurrentPassive(ctx, g.Token)
	must(t, err)
	expectError(t, s.Logout(ctx, g.Token, "bad"), ErrForbidden)
	admit = false
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrForbidden)
	admit = true
	page, err := s.ListSessions(ctx, g.Token, 64, "")
	must(t, err)
	if len(page.Items) != 2 {
		t.Fatal("missing live sessions")
	}
	var untouched bool
	must(t, pool.QueryRow(ctx, "SELECT bool_and(last_used_at IS NULL) FROM sessions").Scan(&untouched))
	if !untouched {
		t.Fatal("unexpected touch")
	}
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	clock.now = start.Add(cfg.IdleTimeout)
	_, err = s.Current(ctx, unused.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = s.Current(ctx, g.Token)
	must(t, err)
	page, err = s.ListSessions(ctx, g.Token, 64, "")
	must(t, err)
	if len(page.Items) != 1 || !page.Items[0].Current {
		t.Fatal("idle session listed")
	}
	clock.now = g.ExpiresAt
	_, err = s.ListSessions(ctx, g.Token, 64, "")
	expectError(t, err, ErrUnauthorized)
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
}

func TestLogoutDuringTouch(t *testing.T) {
	ctx := t.Context()
	cfg := config(NewPostgres(database(t)))
	cfg.IdleTimeout = 10 * time.Minute
	other, err := New(cfg)
	must(t, err)
	g, err := other.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	cfg.Clock.(*clock).now = cfg.Clock.Now().Add(time.Minute)
	cfg.Admit = func(context.Context, Account) bool { must(t, other.Logout(ctx, g.Token, g.CSRF)); return true }
	s, err := New(cfg)
	must(t, err)
	_, err = s.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
	_, err = other.Current(ctx, g.Token)
	expectError(t, err, ErrUnauthorized)
}

func TestAppleUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261229011000)
	_, err := pool.Exec(ctx, `INSERT INTO oidc_returns
 (id,state_hash,browser_hash,config_hash,provider_id,landing_path,kind,phase,issuer,subject,created_at,updated_at,deadline,expires_at)
 VALUES(gen_random_uuid(),$1,$1,$1,'demo','/resume','login','ready',$2,'person',now(),now(),now()+interval '5 minutes',now()+interval '1 minute')`, make([]byte, 32), appleIssuer)
	must(t, err)
	must(t, Migrate(ctx, pool))
	_, err = pool.Exec(ctx, "UPDATE oidc_returns SET refresh_key_version='v1', refresh_ciphertext=sha256('fixture') WHERE refresh_ciphertext IS NULL")
	must(t, err)
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Migrate(ctx, pool))
	var ok bool
	must(t, pool.QueryRow(ctx, "SELECT refresh_key_version='v1' AND refresh_ciphertext=sha256('fixture') FROM oidc_returns").Scan(&ok))
	if !ok {
		t.Fatal("lost ready token")
	}
}

func TestMobileRaces(t *testing.T) {
	base, pool, g, _ := passkeySetup(t)
	s := mobileService(t, base)
	sibling := mobileIssue(t, s, g)
	code := mobileCode(t, s, g)
	var ok bool
	must(t, pool.QueryRow(t.Context(), "SELECT code_hash=sha256($1::bytea) AND strpos(to_json(m)::text,$2)=0 FROM mobile_authorizations m", []byte(code.Code), code.Code).Scan(&ok))
	if !ok {
		t.Fatal("code digest")
	}
	h, err := s.Handler(appOrigin, "__Host-sid", "__Host-proof")
	must(t, err)
	race := func(path string, body any) api.MobilePair {
		t.Helper()
		b, err := json.Marshal(body)
		must(t, err)
		start := make(chan struct{})
		results := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() {
				r := httptest.NewRequest("POST", path, bytes.NewReader(b))
				r.Header.Set("Content-Type", "application/json")
				w := httptest.NewRecorder()
				<-start
				h.ServeHTTP(w, r)
				results <- w
			}()
		}
		close(start)
		a, bad := <-results, <-results
		if bad.Code == 200 {
			a, bad = bad, a
		}
		if a.Code != 200 || bad.Code != 400 || !strings.Contains(bad.Body.String(), "invalid_grant") {
			t.Fatalf("race %d %d", a.Code, bad.Code)
		}
		var pair api.MobilePair
		must(t, json.Unmarshal(a.Body.Bytes(), &pair))
		return pair
	}
	first := race(mobileTokens, code)
	must(t, pool.QueryRow(t.Context(), `SELECT count(*)=1 FROM mobile_tokens m WHERE access_hash=sha256($1::bytea) AND refresh_hash=sha256($2::bytea) AND strpos(to_json(m)::text,$3)=0 AND strpos(to_json(m)::text,$4)=0`, []byte(first.AccessToken), []byte(first.RefreshToken), first.AccessToken, first.RefreshToken).Scan(&ok))
	if !ok {
		t.Fatal("token digests")
	}
	winner := race(mobileTokens+"/refresh", api.MobileRefresh{ClientId: "phone", RefreshToken: first.RefreshToken})
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(winner.AccessToken), nil, 401, "unauthorized", nil)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: winner.RefreshToken}, 400, "invalid_grant", nil)
	mobileCall(t, s, "GET", mobileCurrent, browserHeaders(g), nil, 200, "", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(sibling.AccessToken), nil, 200, "", nil)
	pending := mobileCode(t, s, g)
	must(t, s.Logout(t.Context(), g.Token, g.CSRF))
	mobileCall(t, s, "POST", mobileTokens, nil, pending, 400, "invalid_grant", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(sibling.AccessToken), nil, 200, "", nil)
	mobileCall(t, s, "POST", mobileTokens+"/revoke", nil, api.MobileRefresh{ClientId: "phone", RefreshToken: sibling.RefreshToken}, 204, "", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(sibling.AccessToken), nil, 401, "unauthorized", nil)
}

func TestMobileLifetime(t *testing.T) {
	pool := database(t)
	for i, mode := range []string{"short", "idle", "absolute", "password", "reset", "delete"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			cfg := config(NewPostgres(pool))
			cfg.Lifetime = 45 * 24 * time.Hour
			if mode == "short" {
				cfg.Lifetime = time.Minute
			}
			if mode == "idle" {
				cfg.IdleTimeout = 10 * time.Minute
			}
			base, err := New(cfg)
			must(t, err)
			s := mobileService(t, base)
			email := fmt.Sprintf("mobile%d@example.org", i)
			g, err := s.Signup(ctx, email, factorPassword)
			must(t, err)
			pair := mobileIssue(t, s, g)
			now := cfg.Clock.(*clock)
			if !pair.RefreshExpiresAt.Equal(now.now.Add(min(cfg.Lifetime, 30*24*time.Hour))) {
				t.Fatal("family deadline")
			}
			refresh := api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}
			switch mode {
			case "short":
				if pair.AccessExpiresAt != pair.RefreshExpiresAt {
					t.Fatal("short access")
				}
				now.now = pair.RefreshExpiresAt
			case "idle":
				now.now = now.now.Add(5 * time.Minute)
				mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 200, "", nil)
				now.now = now.now.Add(6 * time.Minute)
				mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &pair)
				refresh.RefreshToken = pair.RefreshToken
				now.now = now.now.Add(cfg.IdleTimeout)
			case "absolute":
				code := mobileCode(t, s, g)
				now.now = now.now.Add(2 * time.Minute)
				mobileCall(t, s, "POST", mobileTokens, nil, code, 400, "invalid_grant", nil)
				now.now = pair.AccessExpiresAt
				mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 401, "unauthorized", nil)
				now.now = pair.RefreshExpiresAt.Add(-time.Minute)
				mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &pair)
				refresh.RefreshToken = pair.RefreshToken
				now.now = now.now.Add(time.Minute)
			case "password":
				must(t, s.ChangePassword(ctx, g.Token, g.CSRF, "updated passphrase", CredentialProof{}))
			case "reset":
				box := new(mailbox)
				mail := emailService(t, s, box)
				must(t, mail.RequestEmailConfirmation(ctx, g.Token, g.CSRF))
				must(t, mail.ConfirmEmail(ctx, box.take(t, Confirmation, email).Token))
				must(t, mail.RequestPasswordReset(ctx, email))
				must(t, mail.ResetPassword(ctx, box.take(t, PasswordReset, email).Token, "updated passphrase"))
			case "delete":
				must(t, accepted(deleting(t, s).DeleteAccount(ctx, g.Token, g.CSRF, DeletionProof{Password: factorPassword})))
			}
			mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 401, "unauthorized", nil)
			mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
		})
	}
}

func TestMobileUpgrade(t *testing.T) {
	for name, damage := range map[string]string{
		"missing column":     "ALTER TABLE accounts_go_mobile_rollback.mobile_tokens DROP COLUMN refresh_hash",
		"missing uniqueness": "ALTER TABLE accounts_go_mobile_rollback.mobile_authorizations DROP CONSTRAINT mobile_authorizations_code_hash_key",
		"missing index":      "DROP INDEX accounts_go_mobile_rollback.mobile_tokens_expiry_idx",
	} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			pool := databaseAt(t, 20261229170005)
			must(t, Rollback(ctx, pool))
			_, err := pool.Exec(ctx, damage)
			must(t, err)
			if err = Migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), "incomplete mobile rollback") {
				t.Fatalf("expected incomplete mobile rollback, got %v", err)
			}
			var intact bool
			must(t, pool.QueryRow(ctx, `SELECT to_regclass('public.mobile_tokens') IS NULL
				AND to_regclass('public.mobile_authorizations') IS NULL
				AND to_regclass('accounts_go_mobile_rollback.mobile_tokens') IS NOT NULL
				AND to_regclass('accounts_go_mobile_rollback.mobile_authorizations') IS NOT NULL`).Scan(&intact))
			if !intact {
				t.Fatal("partial restore")
			}
		})
	}

	ctx := t.Context()
	pool := databaseAt(t, 20261229015000)
	base, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := base.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	must(t, Migrate(ctx, pool))
	app := servingPool(t, pool, "public")
	base, err = New(config(NewPostgres(app)))
	must(t, err)
	s := mobileService(t, base)
	pair := mobileIssue(t, s, g)
	code := mobileCode(t, s, g)
	exec := func(stmt string) { t.Helper(); _, err := pool.Exec(ctx, stmt); must(t, err) }
	denied(t, app, "UPDATE mobile_authorizations SET challenge=sha256('replacement')")
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	exec("CREATE SCHEMA accounts_go_mobile_rollback")
	if Rollback(ctx, pool) == nil {
		t.Fatal("foreign backup")
	}
	exec("DROP SCHEMA accounts_go_mobile_rollback")
	must(t, Rollback(ctx, pool))
	denied(t, app, "TABLE accounts_go_mobile_rollback.mobile_tokens")
	exec("ALTER TABLE accounts_go_mobile_rollback.mobile_tokens RENAME TO displaced")
	if Migrate(ctx, pool) == nil {
		t.Fatal("incomplete backup")
	}
	exec("ALTER TABLE accounts_go_mobile_rollback.displaced RENAME TO mobile_tokens")
	exec("CREATE TABLE public.mobile_tokens(id uuid)")
	if Migrate(ctx, pool) == nil {
		t.Fatal("collision")
	}
	exec("DROP TABLE public.mobile_tokens")
	must(t, Migrate(ctx, pool))
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 200, "", nil)
	mobileCall(t, s, "POST", mobileTokens, nil, code, 200, "", nil)
}

func TestMobileEmptyUpgrade(t *testing.T) {
	for _, exclude := range [][]int64{nil, {20261229015000}} {
		t.Run(fmt.Sprint(exclude), func(t *testing.T) {
			version := int64(20261229015000)
			if len(exclude) > 0 {
				version = 20261229170005
			}
			pool := databaseAt(t, version, exclude...)
			ctx := t.Context()
			must(t, Migrate(ctx, pool))
			must(t, Rollback(ctx, pool))
			must(t, Rollback(ctx, pool))
			must(t, Rollback(ctx, pool))
			must(t, Rollback(ctx, pool))
			must(t, Migrate(ctx, pool))
			var ready bool
			must(t, pool.QueryRow(ctx, `SELECT NOT EXISTS(TABLE mobile_tokens) AND NOT EXISTS(TABLE mobile_authorizations) AND NOT EXISTS(TABLE apple_refresh_tokens)`).Scan(&ready))
			if !ready {
				t.Fatal("unexpected grants")
			}
		})
	}
}

func TestProfileSeedUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261229170005)
	exec := func(sql string) { t.Helper(); _, err := pool.Exec(ctx, sql); must(t, err) }
	exec("ALTER TABLE oidc_returns ADD COLUMN seed_name text")
	if Migrate(ctx, pool) == nil {
		t.Fatal("adopted existing seed column")
	}
	exec("ALTER TABLE oidc_returns DROP COLUMN seed_name")
	must(t, Migrate(ctx, pool))
	exec(`INSERT INTO accounts(id,email,email_key,created_at,updated_at)
 VALUES(gen_random_uuid(),'a@example.org','a@example.org',now(),now());
 INSERT INTO account_profiles(id,account_id,display_name,created_at,updated_at)
 SELECT gen_random_uuid(),id,'Old',now(),now() FROM accounts;
 UPDATE account_profiles SET first_name='Ada';
 INSERT INTO accounts(id,email,email_key,created_at,updated_at)
 VALUES(gen_random_uuid(),'b@example.org','b@example.org',now(),now());
 INSERT INTO account_profiles(id,account_id,display_name,last_name,created_at,updated_at)
 SELECT gen_random_uuid(),id,'Kept','Byron',now(),now() FROM accounts WHERE email='b@example.org';
 INSERT INTO oidc_returns(id,state_hash,browser_hash,config_hash,provider_id,landing_path,kind,phase,issuer,subject,email,email_verified,created_at,updated_at,deadline,expires_at,seed_name)
 VALUES(gen_random_uuid(),sha256('a'),sha256('b'),sha256('c'),'demo','/resume','login','ready','issuer','subject','a@example.org',true,now(),now(),now()+interval '5 minutes',now()+interval '1 minute','Ada')`)
	app := servingPool(t, pool, "public")
	must(t, Rollback(ctx, pool))
	must(t, Rollback(ctx, pool))
	snapshot := func() string {
		t.Helper()
		var result string
		must(t, pool.QueryRow(ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(p) ORDER BY id) FROM account_profiles p),
 (SELECT jsonb_agg(to_jsonb(c) ORDER BY ordinal_position) FROM information_schema.columns c
 WHERE table_schema='public' AND table_name='account_profiles'),
 (SELECT jsonb_agg(pg_get_constraintdef(oid) ORDER BY conname) FROM pg_constraint WHERE conrelid='public.account_profiles'::regclass)
 )::text`).Scan(&result))
		return result
	}
	before := snapshot()
	for _, down := range []bool{false, true, false, true} {
		if down {
			must(t, Rollback(ctx, pool))
			must(t, Rollback(ctx, pool))
		} else {
			must(t, Migrate(ctx, pool))
		}
		if snapshot() != before {
			t.Fatal("profile schema or rows changed across upgrade")
		}
	}
	exec("CREATE SCHEMA accounts_go_profile_seed_rollback")
	if Rollback(ctx, pool) == nil {
		t.Fatal("overwrote backup schema")
	}
	exec("DROP SCHEMA accounts_go_profile_seed_rollback")
	must(t, Rollback(ctx, pool))
	denied(t, app, "TABLE accounts_go_profile_seed_rollback.account_profiles")
	exec("UPDATE oidc_returns SET email_verified=false")
	if Migrate(ctx, pool) == nil {
		t.Fatal("restored a seed without proof")
	}
	exec(`DELETE FROM oidc_returns;
 DELETE FROM account_profiles WHERE display_name='Old';
 INSERT INTO account_profiles(id,account_id,display_name,created_at,updated_at)
 SELECT gen_random_uuid(),id,'Replacement',now(),now() FROM accounts WHERE email='a@example.org'`)
	var kept bool
	must(t, pool.QueryRow(ctx, `SELECT count(*)=1 AND count(*) FILTER (WHERE last_name='Byron')=1 FROM accounts_go_profile_seed_rollback.account_profiles`).Scan(&kept))
	if !kept {
		t.Fatal("private copy retained erased names or lost survivor")
	}
	must(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='accounts_go_profile_seed_rollback.account_profiles'::regclass
 AND confrelid='public.account_profiles'::regclass AND confdeltype='c' AND convalidated)`).Scan(&kept))
	if !kept {
		t.Fatal("missing validated profile cascade")
	}
	for range 10 {
		must(t, Rollback(ctx, pool))
	}
	must(t, Migrate(ctx, pool))
	var ok bool
	must(t, pool.QueryRow(ctx, `SELECT first_name IS NULL AND last_name IS NULL AND display_name='Replacement'
 AND EXISTS(SELECT FROM account_profiles WHERE display_name='Kept' AND last_name='Byron')
 AND NOT EXISTS(TABLE oidc_returns) AND to_regnamespace('accounts_go_profile_seed_rollback') IS NULL FROM account_profiles WHERE display_name='Replacement'`).Scan(&ok))
	if !ok {
		t.Fatal("restored a consumed result or erased name")
	}
}

func TestLogoutAllExpiryUnderLock(t *testing.T) {
	testExpiryUnderLock(t, false)
}

func TestProfileExpiryUnderLock(t *testing.T) {
	testExpiryUnderLock(t, true)
}

func testExpiryUnderLock(t *testing.T, edit bool) {
	t.Helper()
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	cfg.IdleTimeout = 10 * time.Minute
	start := cfg.Clock.Now()
	var expired atomic.Bool
	cfg.Clock = snapshotClock(func() time.Time {
		if expired.Load() {
			return start.Add(cfg.IdleTimeout)
		}
		return start
	})
	s, err := New(cfg)
	must(t, err)
	s, err = s.WithProfiles(selfOnly)
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	_, err = s.UpdateProfile(ctx, g.Token, g.CSRF, ProfileUpdate{SetFirstName: true, FirstName: new("Ada")})
	must(t, err)
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	lock := "SELECT id FROM sessions FOR UPDATE"
	if edit {
		lock = "SELECT id FROM accounts FOR UPDATE"
	}
	_, err = tx.Exec(ctx, lock)
	must(t, err)
	result := make(chan error, 1)
	go func() {
		if edit {
			_, err := s.UpdateProfile(ctx, g.Token, g.CSRF, ProfileUpdate{SetFirstName: true, FirstName: new("Grace")})
			result <- err
			return
		}
		result <- s.LogoutAll(ctx, g.Token, g.CSRF)
	}()
	waitForSessionWriter(t, ctx, pool, tx)
	expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-result, ErrUnauthorized)
	expired.Store(false)
	profile, err := s.Profile(ctx, g.Token)
	must(t, err)
	if profile.FirstName == nil || *profile.FirstName != "Ada" {
		t.Fatal("profile changed after idle expiry")
	}
}

func TestProfileSeedReturn(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	store := NewPostgres(pool).(OIDCReturnStore)
	clock := config(NewPostgres(pool)).Clock
	now := clock.Now()
	create := func(verified bool) OIDCReturn {
		t.Helper()
		id, err := uuid.NewV7()
		must(t, err)
		a := OIDCAttempt{Provider: "demo", Issuer: "https://id.example.org", ClientID: "app", RedirectURI: appOrigin + "/return", Kind: "login", Method: "S256", Verifier: new("fixture"), CreatedAt: now, ExpiresAt: now.Add(5 * time.Minute), State: sha256.Sum256(id[:])}
		must(t, store.SaveReturn(ctx, OIDCReturn{Attempt: a, ID: id, Path: "/resume"}, Credential{}, clock, "", Authorization{}))
		r, err := store.ClaimReturn(ctx, a.Provider, a.State, a.Browser, now)
		must(t, err)
		r.Identity = Identity{a.Issuer, "person"}
		r.Phase, r.Email, r.EmailVerified = "ready", factorEmail, verified
		r.ProfileSeed = &ProfileSeed{GivenName: new(" -Ada "), FamilyName: new("  "), Name: new("Ada L-"), PictureURL: new("https://images.example.org/p")}
		must(t, store.FinishReturn(ctx, r, now))
		found, err := store.FindReturn(ctx, id, a.Browser, now)
		must(t, err)
		return found
	}
	if create(false).ProfileSeed != nil {
		t.Fatal("unverified seed")
	}
	r := create(true)
	seed := r.ProfileSeed
	if seed == nil || *seed.GivenName != "-Ada" || seed.FamilyName != nil || *seed.Name != "Ada L-" || seed.PictureURL == nil {
		t.Fatal("seed round trip")
	}
	_, err := store.FindReturn(ctx, r.ID, r.Attempt.Browser, now.Add(time.Minute))
	expectError(t, err, ErrUnauthorized)
	must(t, store.TakeReturn(ctx, r, now))
	expectError(t, store.TakeReturn(ctx, r, now), ErrUnauthorized)
	_, err = store.FindReturn(ctx, r.ID, r.Attempt.Browser, now)
	expectError(t, err, ErrUnauthorized)
	create(true)
	now = now.Add(time.Minute)
	create(false)
	var count int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM oidc_returns WHERE seed_name IS NOT NULL").Scan(&count))
	if count != 0 {
		t.Fatal("expired seed retained")
	}
}

func TestSeedIdentity(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := database(t)
	store := NewPostgres(pool)
	s, err := New(config(store))
	must(t, err)
	s, err = s.WithProfiles(selfOnly)
	must(t, err)
	identity := Identity{"https://id.example.org", "person"}
	prepared := PrepareProfileSeed(ProfileSeed{GivenName: new(" Ada "), FamilyName: new("Byron")}, "image/png", bytes.NewReader(testPNG(t)))
	if prepared.PictureVersion == nil || prepared.PictureVersion.Version() != 7 || !bytes.HasPrefix(prepared.JPEG, []byte{0xff, 0xd8}) {
		t.Fatal("unnormalized picture")
	}
	var calls atomic.Int32
	create := func(email string, fail bool) error {
		id, err := uuid.NewV7()
		if err != nil {
			return err
		}
		c := Credential{Account: Account{id, email}, EmailKey: email}
		_, err = s.issue(ctx, false, c, func(ctx context.Context, c Credential, g Session) error {
			return store.(SeedIdentityStore).CreateIdentityWithSeed(ctx, c, identity, email, g, prepared, func(ctx context.Context, tx pgx.Tx, a Account) error {
				calls.Add(1)
				var first string
				if err := tx.QueryRow(ctx, "SELECT first_name FROM account_profiles WHERE account_id=$1", a.ID).Scan(&first); err != nil {
					return err
				}
				if first != "Ada" || fail {
					return ErrForbidden
				}
				return nil
			})
		})
		return err
	}
	expectError(t, create(factorEmail, true), ErrForbidden)
	_, err = store.Find(ctx, factorEmail)
	expectError(t, err, ErrUnauthorized)
	results := make(chan error, 2)
	for _, email := range []string{factorEmail, "other@example.org"} {
		go func() { results <- create(email, false) }()
	}
	a, b := <-results, <-results
	if a != nil {
		a, b = b, a
	}
	must(t, a)
	expectError(t, b, ErrUnauthorized)
	if calls.Load() != 2 {
		t.Fatal("hook ran on a lost race")
	}
	g, err := s.SignInVerifiedIdentity(ctx, VerifiedIdentity{Identity: identity})
	must(t, err)
	p, err := s.Profile(ctx, g.Token)
	must(t, err)
	if p.Label() != "Ada Byron" || *p.PictureVersion != *prepared.PictureVersion {
		t.Fatal("later login changed profile")
	}
	jpeg, err := s.Picture(ctx, g.Token, p.ID, *p.PictureVersion)
	must(t, err)
	if !bytes.Equal(jpeg, prepared.JPEG) {
		t.Fatal("changed picture")
	}
}

func TestSessionPageLiveness(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	pool := database(t)
	cfg := config(NewPostgres(pool))
	cfg.IdleTimeout = cfg.Lifetime
	c := cfg.Clock.(*clock)
	s, err := New(cfg)
	must(t, err)
	old, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	c.now = c.now.Add(time.Minute)
	_, err = s.Current(ctx, old.Token)
	must(t, err)
	login := func() Grant {
		t.Helper()
		g, err := s.Login(ctx, factorEmail, factorPassword)
		must(t, err)
		return g
	}
	caller, revoked := login(), login()
	must(t, s.Logout(ctx, revoked.Token, revoked.CSRF))
	c.now = old.ExpiresAt
	for _, g := range []Grant{old, revoked} {
		_, err = s.ListSessions(ctx, g.Token, 64, "")
		expectError(t, err, ErrUnauthorized)
	}
	page, err := s.ListSessions(ctx, caller.Token, 64, "")
	must(t, err)
	if len(page.Items) != 1 || !page.Items[0].Current || page.NextCursor != "" {
		t.Fatal("dead sibling listed")
	}

	newest := login()
	c.now = c.now.Add(40 * time.Second)
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM sessions FOR UPDATE")
	must(t, err)
	result := make(chan error, 1)
	go func() {
		_, err := s.Current(ctx, newest.Token)
		result <- err
	}()
	waitForSessionWriter(t, ctx, pool, tx)
	first, err := s.ListSessions(ctx, caller.Token, 1, "")
	must(t, err)
	if len(first.Items) != 1 || first.Items[0].Current || first.NextCursor == "" || !first.Items[0].LastUsedAt.Equal(old.ExpiresAt) {
		t.Fatal("unexpected page during touch")
	}
	must(t, tx.Commit(ctx))
	must(t, <-result)
	again, err := s.ListSessions(ctx, caller.Token, 1, "")
	must(t, err)
	if len(again.Items) != 1 || !again.Items[0].LastUsedAt.Equal(c.now) || again.NextCursor != first.NextCursor {
		t.Fatal("touch changed pagination or was not recorded")
	}
	rest, err := s.ListSessions(ctx, caller.Token, 1, first.NextCursor)
	must(t, err)
	if len(rest.Items) != 1 || !rest.Items[0].Current || rest.NextCursor != "" {
		t.Fatal("lost caller after touch")
	}
	must(t, deleting(t, s).DeleteAccountAsOperator(ctx, caller.Account.ID))
	_, err = s.ListSessions(ctx, caller.Token, 64, "")
	expectError(t, err, ErrUnauthorized)
}

func waitForSessionWriter(t *testing.T, ctx context.Context, pool *pgxpool.Pool, tx pgx.Tx) {
	t.Helper()
	for waiting := false; !waiting; {
		must(t, pool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting))
	}
}

func TestMobileAdmissionPool(t *testing.T) {
	base, pool, g, _ := passkeySetup(t)
	pair := mobileIssue(t, mobileService(t, base), g)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cfg := pool.Config()
	cfg.MaxConns = 4
	limited, err := pgxpool.NewWithConfig(ctx, cfg)
	must(t, err)
	defer limited.Close()
	c := config(NewPostgres(limited))
	var entered atomic.Int32
	ready := make(chan struct{})
	c.Admit = func(ctx context.Context, _ Account) bool {
		if entered.Add(1) == 8 {
			close(ready)
		}
		select {
		case <-ctx.Done():
			return false
		case <-ready:
		}
		_, err := limited.Exec(ctx, "SELECT 1")
		return err == nil
	}
	service, err := New(c)
	must(t, err)
	s := mobileService(t, service)
	results := make(chan error, 8)
	for range 8 {
		go func() {
			r := httptest.NewRequestWithContext(ctx, "GET", "/", nil)
			r.Header = bearerHeaders(pair.AccessToken)
			_, _, err := s.AuthenticateMobile(r)
			results <- err
		}()
	}
	for range 8 {
		if err := <-results; err != nil {
			t.Errorf("authentication: %v", err)
		}
	}
	if entered.Load() != 8 {
		t.Fatal("admissions", entered.Load())
	}
}

func TestMobileAdmissionRotation(t *testing.T) {
	base, _, g, _ := passkeySetup(t)
	s := mobileService(t, base)
	denied := *s
	calls := 0
	denied.cfg.Admit = func(context.Context, Account) bool { calls++; return false }
	pair := mobileIssue(t, s, g)
	refresh := api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}
	mobileCall(t, &denied, "POST", mobileTokens+"/revoke", nil, refresh, 204, "", nil)
	pair = mobileIssue(t, s, g)
	refresh.RefreshToken = pair.RefreshToken
	var winner api.MobilePair
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &winner)
	mobileCall(t, &denied, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
	if calls != 0 {
		t.Fatal("unexpected admission")
	}
	pair = mobileIssue(t, s, g)
	refresh.RefreshToken = pair.RefreshToken
	refresh.ClientId = "tablet"
	mobileCall(t, &denied, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
	refresh.ClientId = "phone"
	denied.cfg.Admit = func(context.Context, Account) bool {
		calls++
		mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &winner)
		return false
	}
	mobileCall(t, &denied, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
	if calls != 2 {
		t.Fatal("admissions", calls)
	}
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(winner.AccessToken), nil, 401, "unauthorized", nil)
	pair = mobileIssue(t, s, g)
	refresh.RefreshToken = pair.RefreshToken
	denied.cfg.Admit = func(context.Context, Account) bool {
		s.cfg.Clock.(*clock).now = pair.RefreshExpiresAt
		return false
	}
	mobileCall(t, &denied, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
}

func TestMobilePruning(t *testing.T) {
	ctx := t.Context()
	pool := database(t)
	cfg := config(NewPostgres(servingPool(t, pool, "public")))
	base, err := New(cfg)
	must(t, err)
	s := mobileService(t, base)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	c := cfg.Clock.(*clock)
	step := func() { c.now = c.now.Add(time.Microsecond) }
	for range 3 {
		mobileCode(t, s, g)
		step()
	}
	c.now = c.now.Add(2*time.Minute - 2*time.Microsecond)
	code := mobileCode(t, s, g)
	check := func(sql string, want int) {
		t.Helper()
		var count int
		must(t, pool.QueryRow(ctx, sql, c.now).Scan(&count))
		if count != want {
			t.Errorf("%s: got %d want %d", sql, count, want)
		}
	}
	check("SELECT count(*) FROM mobile_authorizations WHERE expires_at<=$1", 0)
	check("SELECT count(*) FROM mobile_authorizations WHERE expires_at>$1", 2)
	seed := func() {
		t.Helper()
		for range 3 {
			mobileIssue(t, s, g)
			step()
		}
		_, err := pool.Exec(ctx, `UPDATE mobile_tokens SET expires_at=created_at+interval '1 minute',access_expires_at=created_at+interval '30 seconds' WHERE created_at >= $1::timestamptz-interval '3 microseconds'`, c.now)
		must(t, err)
		c.now = c.now.Add(time.Minute - 2*time.Microsecond)
	}
	seed()
	var pair api.MobilePair
	mobileCall(t, s, "POST", mobileTokens, nil, code, 200, "", &pair)
	check("SELECT count(*) FROM mobile_tokens WHERE expires_at<=$1", 0)
	check("SELECT count(*) FROM mobile_tokens WHERE expires_at>$1", 2)
	step()
	step()
	step()
	seed()
	refresh := api.MobileRefresh{ClientId: "phone", RefreshToken: pair.RefreshToken}
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 200, "", &pair)
	check("SELECT count(*) FROM mobile_tokens WHERE expires_at<=$1", 0)
	check("SELECT count(*) FROM mobile_tokens WHERE expires_at>$1", 3)
	mobileIssue(t, s, g)
	mobileCall(t, s, "POST", mobileTokens+"/refresh", nil, refresh, 400, "invalid_grant", nil)
	mobileCall(t, s, "GET", mobileCurrent, bearerHeaders(pair.AccessToken), nil, 401, "unauthorized", nil)
}

func TestLogoutOthersExpiryUnderLock(t *testing.T) {
	for _, tc := range []struct {
		name           string
		idle, deadline time.Duration
	}{
		{"absolute", 0, time.Hour}, {"idle", 10 * time.Minute, 10 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			pool := database(t)
			cfg := config(NewPostgres(pool))
			cfg.IdleTimeout = tc.idle
			start := cfg.Clock.Now()
			var elapsed atomic.Int64
			cfg.Clock = snapshotClock(func() time.Time { return start.Add(time.Duration(elapsed.Load())) })
			s, err := New(cfg)
			must(t, err)
			caller, err := s.Signup(ctx, factorEmail, factorPassword)
			must(t, err)
			elapsed.Store(int64(time.Minute))
			other, err := s.Login(ctx, factorEmail, factorPassword)
			must(t, err)
			tx, err := pool.Begin(ctx)
			must(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, "SELECT id FROM sessions FOR UPDATE")
			must(t, err)
			result := make(chan error, 1)
			go func() { result <- s.LogoutOthers(ctx, caller.Token, caller.CSRF) }()
			waitForSessionWriter(t, ctx, pool, tx)
			elapsed.Store(int64(tc.deadline))
			must(t, tx.Commit(ctx))
			expectError(t, <-result, ErrUnauthorized)
			_, err = s.Current(ctx, other.Token)
			must(t, err)
		})
	}
}

func TestLogoutOthersConcurrent(t *testing.T) {
	for _, same := range []bool{true, false} {
		name := "distinct"
		if same {
			name = "same"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			pool := database(t)
			s, err := New(config(NewPostgres(pool)))
			must(t, err)
			first, err := s.Signup(ctx, factorEmail, factorPassword)
			must(t, err)
			second, err := s.Login(ctx, factorEmail, factorPassword)
			must(t, err)
			tx, err := pool.Begin(ctx)
			must(t, err)
			defer func() { _ = tx.Rollback(ctx) }()
			_, err = tx.Exec(ctx, "SELECT id FROM accounts FOR UPDATE")
			must(t, err)
			start := func(g Grant) <-chan error {
				result := make(chan error, 1)
				go func() { result <- s.LogoutOthers(ctx, g.Token, g.CSRF) }()
				return result
			}
			a := start(first)
			caller := second
			if same {
				caller = first
			}
			b := start(caller)
			for waiting := false; !waiting; {
				must(t, pool.QueryRow(ctx, `SELECT count(*)=2 FROM pg_stat_activity
 WHERE datname=current_database() AND cardinality(pg_blocking_pids(pid))>0`).Scan(&waiting))
			}
			must(t, tx.Commit(ctx))
			winner, loser := first, second
			ea, eb := <-a, <-b
			if same {
				must(t, ea)
				must(t, eb)
			} else {
				if ea != nil {
					winner, loser = second, first
					ea, eb = eb, ea
				}
				must(t, ea)
				expectError(t, eb, ErrUnauthorized)
			}
			_, err = s.Current(ctx, loser.Token)
			expectError(t, err, ErrUnauthorized)
			page, err := s.ListSessions(ctx, winner.Token, 2, "")
			must(t, err)
			if len(page.Items) != 1 || !page.Items[0].Current {
				t.Fatal("expected only the winner")
			}
		})
	}
}

func TestEmailPasskeyUpgrade(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	pool := databaseAt(t, 20261229211020)
	s, err := New(config(NewPostgres(pool)))
	must(t, err)
	g, err := s.Signup(ctx, factorEmail, factorPassword)
	must(t, err)
	for _, object := range []string{"TABLE email_passkey_codes", "TABLE email_passkey_challenges_session_id_idx", "SCHEMA accounts_go_email_passkeys_rollback"} {
		stmt := "CREATE " + object
		if strings.HasPrefix(object, "TABLE") {
			stmt += " (id int)"
		}
		_, err = pool.Exec(ctx, stmt)
		must(t, err)
		if err = Migrate(ctx, pool); err == nil || !strings.Contains(err.Error(), "email passkey") {
			t.Fatal("expected collision", err)
		}
		_, err = pool.Exec(ctx, "DROP "+object)
		must(t, err)
	}
	must(t, Migrate(ctx, pool))
	app := servingPool(t, pool, "public")
	s, err = New(config(NewPostgres(app)))
	must(t, err)
	b := new(mailbox)
	s, err = verifiedEmailService(t, s, g, b).WithPasskeys(rpConfig())
	must(t, err)
	s, err = s.WithEmailPasskeyFactor()
	must(t, err)
	f := fixture(g.Account.ID)
	must(t, enrollKey(t, s, g, f))
	codes := selectForEmail(t, s, g, f)
	pending := emailPending(t, s, b, g)
	options, err := s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	var data string
	must(t, pool.QueryRow(ctx, `SELECT to_jsonb(c)::text||to_jsonb(k)::text FROM email_passkey_challenges c CROSS JOIN email_passkey_codes k ORDER BY k.id LIMIT 1`).Scan(&data))
	for _, secret := range append(codes.Codes, pending.Challenge, options.Browser) {
		if strings.Contains(data, secret) {
			t.Fatal("stored bearer secret")
		}
	}
	var count int
	must(t, pool.QueryRow(ctx, `SELECT count(*) FROM pg_indexes WHERE schemaname='public' AND tablename LIKE 'email_passkey_%' AND indexdef ~ ' USING btree [(](account_id|expires_at|enrollment_id|session_id)[)]$'`).Scan(&count))
	if count != 7 {
		t.Fatal("missing index", count)
	}
	must(t, Rollback(ctx, pool))
	denied(t, app, "TABLE accounts_go_email_passkeys_rollback.email_passkey_codes")
	must(t, Migrate(ctx, pool))
	_, _, err = s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, options.Browser, f.ceremonyResponse(t, options.Options, 13, 2, true), Proof{})
	must(t, err)
}

func TestEmailPasskeyExpiryUnderLock(t *testing.T) {
	s, pool, g, f := passkeySetup(t)
	b := new(mailbox)
	s, err := verifiedEmailService(t, s, g, b).WithEmailPasskeyFactor()
	must(t, err)
	must(t, enrollKey(t, s, g, f))
	selectForEmail(t, s, g, f)
	pending := emailPending(t, s, b, g)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	o, err := s.BeginEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin)
	must(t, err)
	body := f.ceremonyResponse(t, o.Options, 13, 2, true)
	start := s.cfg.Clock.Now()
	var expired atomic.Bool
	s.cfg.Clock = snapshotClock(func() time.Time {
		if expired.Load() {
			return pending.ExpiresAt
		}
		return start
	})
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM accounts WHERE id=$1 FOR UPDATE", g.Account.ID)
	must(t, err)
	done := make(chan error, 1)
	go func() {
		_, _, err := s.FinishEmailPasskeyLogin(ctx, pending.Challenge, rpOrigin, o.Browser, body, Proof{})
		done <- err
	}()
	waitForSessionWriter(t, ctx, pool, tx)
	expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-done, ErrUnauthorized)
	if len(b.messages) != 0 {
		t.Fatal("sent notice after expiry")
	}
}

func TestDisableEmailPasskeysIdleExpiryUnderLock(t *testing.T) {
	t.Parallel()
	s, pool, g, f := passkeySetup(t)
	s, err := verifiedEmailService(t, s, g, new(mailbox)).WithEmailPasskeyFactor()
	must(t, err)
	s.cfg.IdleTimeout = 10 * time.Minute
	s.cfg.FreshAuthMaxAge = 15 * time.Minute
	must(t, enrollKey(t, s, g, f))
	selectForEmail(t, s, g, f)

	start := s.cfg.Clock.Now()
	var expired atomic.Bool
	s.cfg.Clock = snapshotClock(func() time.Time {
		if expired.Load() {
			return start.Add(s.cfg.IdleTimeout)
		}
		return start
	})
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	tx, err := pool.Begin(ctx)
	must(t, err)
	defer func() { _ = tx.Rollback(ctx) }()
	_, err = tx.Exec(ctx, "SELECT id FROM accounts WHERE id=$1 FOR UPDATE", g.Account.ID)
	must(t, err)
	done := make(chan error, 1)
	go func() { done <- s.DisableEmailPasskeys(ctx, g.Token, g.CSRF) }()
	waitForSessionWriter(t, ctx, pool, tx)
	expired.Store(true)
	must(t, tx.Commit(ctx))
	expectError(t, <-done, ErrUnauthorized)

	var remaining int
	must(t, pool.QueryRow(ctx, "SELECT count(*) FROM email_passkey_codes WHERE account_id=$1", g.Account.ID).Scan(&remaining))
	if remaining != 10 {
		t.Fatal("recovery codes changed after idle expiry")
	}
}
