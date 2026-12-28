// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func selfOnly(_ context.Context, a Account, id uuid.UUID) bool { return a.ID == id }

func TestDisplayName(t *testing.T) {
	t.Parallel()
	limit := strings.Repeat("吉", 100)
	for _, tc := range []struct{ name, input, want string }{
		{"spaces", "  Å  李  عمر\u00a0", "Å  李  عمر"},
		{"limit", limit, limit},
		{"long", limit + "x", ""},
		{"blank", " \u3000", ""},
		{"empty", "", ""},
		{"control", "\tAda", ""},
		{"C1", "Ada\u0085", ""},
		{"invalid", "\xff", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateDisplayName(tc.input)
			if tc.want == "" {
				expectError(t, err, ErrInvalid)
			} else {
				must(t, err)
			}
			if got != tc.want {
				t.Error(got)
			}
		})
	}
	p := Profile{Account: Account{Email: "a@example.org"}}
	if p.Label() != p.Email {
		t.Fatal("lost domain")
	}
	p.DisplayName = &limit
	if p.Label() != limit {
		t.Fatal("lost name")
	}
}

func TestProfileConfiguration(t *testing.T) {
	t.Parallel()
	base, err := New(config(methodStore{}))
	must(t, err)
	_, err = base.WithProfiles(selfOnly)
	expectError(t, err, ErrInvalid)
	store := struct {
		ProfileStore
		OIDCStore
	}{}
	base, err = New(config(store))
	must(t, err)
	_, err = base.WithProfiles(nil)
	expectError(t, err, ErrInvalid)
	enabled, err := base.WithProfiles(selfOnly)
	must(t, err)
	oidc, f := testProvider(t, base, "https://id.example.org")
	_, err = enabled.WithOIDC(t.Context(), "__Host-oidc", f.config)
	expectError(t, err, ErrInvalid)
	_, err = oidc.WithProfiles(selfOnly)
	expectError(t, err, ErrInvalid)
	if base.profiles != nil {
		t.Fatal("modified original")
	}
}
