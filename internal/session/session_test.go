// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/sha256"
	"testing"
)

func TestDigest(t *testing.T) {
	v := New()
	got, ok := Digest(v)
	if !ok || got != sha256.Sum256([]byte(v)) || v == New() {
		t.Fatal("token format")
	}
	if _, ok = Digest(v + "="); ok {
		t.Fatal("accepted padding")
	}
}
