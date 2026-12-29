// SPDX-License-Identifier: Apache-2.0

package accounts

import (
	"context"
	"encoding/json"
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
	p.LastName = new("Lovelace")
	if p.Label() != "Lovelace" {
		t.Fatal("family name alone")
	}
	p.FirstName = new("Ada")
	if p.Label() != "Ada Lovelace" {
		t.Fatal("joined name")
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

func TestOptionalSeedFields(t *testing.T) {
	t.Parallel()
	seed := ProfileSeed{GivenName: new(" 吉 "), FamilyName: new(strings.Repeat("吉", 101)), Name: new(" \t"), PictureURL: new("https://example.org/a?signature=private")}
	p := PrepareProfileSeed(seed, "image/png", strings.NewReader("invalid"))
	if *p.FirstName != "吉" || p.LastName != nil || p.DisplayName != nil || p.PictureVersion != nil || p.JPEG != nil || cleanSeed(seed).PictureURL != nil {
		t.Fatal("invalid seed field affected another")
	}
	data, err := json.Marshal(OIDCReturn{ProfileSeed: &seed})
	must(t, err)
	if strings.Contains(string(data), "ProfileSeed") || strings.Contains(string(data), "private") {
		t.Fatal("exposed seed")
	}
}
