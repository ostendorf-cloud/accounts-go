// SPDX-License-Identifier: Apache-2.0

package postgres

import (
	"strings"
	"testing"
)

func TestSchema(t *testing.T) {
	t.Parallel()
	max := strings.Repeat("a", 42)
	for input, want := range map[string]Schema{"": "accounts_go", "public": Public, "tenant_2": "tenant_2", max: Schema(max)} {
		t.Run(input, func(t *testing.T) {
			s, err := Resolve(input)
			if err != nil || s != want {
				t.Fatal(s, err)
			}
			mobile := "ag_rb_" + string(s) + "_20261229170005"
			if s == Public {
				mobile = "accounts_go_mobile_rollback"
			}
			if got := s.render("20261229170005", "CREATE SCHEMA accounts_go_mobile_rollback;"); got != "CREATE SCHEMA "+mobile+";" || len(mobile) > 63 {
				t.Fatal(got)
			}
			seed := "ag_rb_" + string(s) + "_20261229174612"
			if s == Public {
				seed = "accounts_go_profile_seed_rollback"
			}
			if got := s.render("20261229174612", "CREATE SCHEMA accounts_go_profile_seed_rollback;"); !strings.HasPrefix(got, "CREATE SCHEMA "+seed+";") || len(seed) > 63 {
				t.Fatal(got)
			}
			for _, got := range []string{s.render(profileSeedVersion, "CREATE SCHEMA accounts_go_profile_seed_rollback;"), s.render("20261229211020", profileCopyMigration)} {
				if !strings.Contains(got, "ALTER TABLE "+seed+".account_profiles") || !strings.Contains(got, "REFERENCES "+string(s)+".account_profiles(id)") {
					t.Fatal(got)
				}
			}
			const sql = "SELECT to_regclass('public.accounts'), public_key, republic.x, accounts_go_other_rollback; CREATE SCHEMA accounts_go_rollback; ALTER TABLE accounts_go_rollback.accounts SET SCHEMA public; REVOKE ALL ON SCHEMA accounts_go_rollback FROM PUBLIC;"
			backup := "ag_rb_" + string(s) + "_20261227083824"
			if s == Public {
				backup = "accounts_go_rollback"
			}
			expected := "SELECT to_regclass('" + string(s) + ".accounts'), public_key, republic.x, accounts_go_other_rollback; CREATE SCHEMA " + backup + "; ALTER TABLE " + backup + ".accounts SET SCHEMA " + string(s) + "; REVOKE ALL ON SCHEMA " + backup + " FROM PUBLIC;"
			if got := s.render("20261227083824", sql); got != expected || len(backup) > 63 {
				t.Fatal(got)
			}
		})
	}
}

func TestEmailPasskeySchema(t *testing.T) {
	t.Parallel()
	const version = "20261231230200"
	data, err := migrations.ReadFile("migrations/" + version + "_email_passkeys.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"", "tenant_2", "public", strings.Repeat("x", 42)} {
		s, err := Resolve(name)
		if err != nil {
			t.Fatal(err)
		}
		sql := s.render(version, string(data))
		backup := "ag_rb_" + string(s) + "_" + version
		if s == Public {
			backup = "accounts_go_email_passkeys_rollback"
		}
		if len(backup) > 63 || !strings.Contains(sql, "REVOKE ALL ON SCHEMA "+backup+" FROM PUBLIC") {
			t.Fatal(name)
		}
		for _, table := range []string{"policies", "selections", "codes", "challenges"} {
			if !strings.Contains(sql, "ALTER TABLE "+backup+".email_passkey_"+table+" SET SCHEMA "+string(s)+";") || !strings.Contains(sql, "ALTER TABLE "+string(s)+".email_passkey_"+table+" SET SCHEMA "+backup+";") {
				t.Fatal(name, table)
			}
		}
	}
}
