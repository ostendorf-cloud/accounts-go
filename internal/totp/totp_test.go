// SPDX-License-Identifier: Apache-2.0

package totp

import (
	"crypto/sha256"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWindow(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, code      string
		sec, last, want int64
	}{
		{"previous", "287082", 60, 0, 1}, {"current", "359152", 89, 1, 2}, {"next", "969429", 60, 2, 3}, {"replay", "359152", 60, 2, 0}, {"old", "287082", 90, 0, 0}, {"early", "969429", 59, 0, 0}, {"invalid", "wrong", 60, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := Match([]byte("12345678901234567890"), tc.code, time.Unix(tc.sec, 0), tc.last)
			if ok != (tc.want != 0) || ok && got != tc.want {
				t.Fatal(got, ok)
			}
		})
	}
}

func TestFormats(t *testing.T) {
	t.Parallel()
	key := make([]byte, 32)
	sealed, _, err := Setup(key, uuid.Nil, "Example", "reader@example.org")
	if err != nil || len(sealed) != 48 {
		t.Fatal(err)
	}
	if _, err = Open(key, uuid.Nil, sealed); err != nil {
		t.Fatal(err)
	}
	if _, err = Open(key, uuid.UUID{1}, sealed); err == nil {
		t.Fatal("wrong owner")
	}
	sealed[12] ^= 1
	if _, err = Open(key, uuid.Nil, sealed); err == nil {
		t.Fatal("tampered")
	}
	h, ok := Hash("OiL23- ABCDE")
	if !ok || h != sha256.Sum256([]byte("01123abcde")) {
		t.Fatal("normalization")
	}
	codes, hashes := Codes()
	seen := map[[32]byte]bool{}
	for i, code := range codes {
		h, ok := Hash(code)
		if !ok || seen[h] || hashes[i] != h {
			t.Fatal("invalid recovery set")
		}
		seen[h] = true
	}
	if len(seen) != 10 {
		t.Fatal("count")
	}
}

func TestHighestMatch(t *testing.T) {
	t.Parallel()
	step, ok := matchWindow("123456", 10, 9, func(uint64) (string, error) { return "123456", nil })
	if !ok || step != 11 {
		t.Fatal("did not spend highest matching step")
	}
}
