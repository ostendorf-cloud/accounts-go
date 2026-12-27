// SPDX-License-Identifier: Apache-2.0

package password

import (
	"strings"
	"testing"
)

func TestVerify(t *testing.T) {
	const value = "a synthetic password"
	h := Hash(value)
	if !Verify(&h, value) || Verify(&h, "wrong") || Verify(nil, value) {
		t.Fatal("password mismatch")
	}
	for _, bad := range []string{"", strings.Repeat("x", 10000), h + "=", h[:len(h)-1], strings.Replace(h, "19456", "4294967295", 1), strings.Replace(h, "p=1", "p=0", 1), strings.Replace(h, "t=2", "t=2x", 1), strings.Replace(h, "v=19", "v=16", 1)} {
		if Verify(&bad, value) {
			t.Error("accepted damaged hash")
		}
	}
}
