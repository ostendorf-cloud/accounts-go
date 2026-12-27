// SPDX-License-Identifier: Apache-2.0

package password

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

const memory = 19 * 1024

func Hash(value string) string {
	var salt [16]byte
	rand.Read(salt[:])
	key := argon2.IDKey([]byte(value), salt[:], 2, memory, 1, 32)
	return "$argon2id$v=19$m=19456,t=2,p=1$" + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" + base64.RawStdEncoding.EncodeToString(key)
}

func Verify(hash *string, value string) bool {
	if hash != nil && len(*hash) <= 128 {
		parts := strings.Split(*hash, "$")
		if len(parts) == 6 && parts[0] == "" && parts[1] == "argon2id" && parts[2] == "v=19" && len(parts[4]) == 22 && len(parts[5]) == 43 {
			var m, t uint32
			var p uint8
			_, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p)
			salt, e1 := base64.RawStdEncoding.Strict().DecodeString(parts[4])
			want, e2 := base64.RawStdEncoding.Strict().DecodeString(parts[5])
			if err == nil && parts[3] == fmt.Sprintf("m=%d,t=%d,p=%d", m, t, p) &&
				m >= memory && m <= 65536 && t >= 2 && t <= 4 && p >= 1 && p <= 4 &&
				e1 == nil && e2 == nil && len(salt) == 16 && len(want) == 32 {
				got := argon2.IDKey([]byte(value), salt, t, m, p, 32)
				return subtle.ConstantTimeCompare(got, want) == 1
			}
		}
	}
	// Match the work of a normal login for missing or damaged credentials.
	argon2.IDKey([]byte(value), make([]byte, 16), 2, memory, 1, 32)
	return false
}
