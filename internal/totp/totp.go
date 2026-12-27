// SPDX-License-Identifier: Apache-2.0

// Package totp implements the authenticator and recovery credential formats.
package totp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/pquerna/otp/hotp"
)

func box(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, errors.New("invalid encryption key")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(b)
}

func Setup(key []byte, id uuid.UUID, issuer, email string) ([]byte, string, error) {
	b, err := box(key)
	if err != nil {
		return nil, "", err
	}
	raw := make([]byte, 20)
	rand.Read(raw)
	params := url.Values{"issuer": {issuer}, "secret": {base32.StdEncoding.EncodeToString(raw)}, "algorithm": {"SHA1"}, "digits": {"6"}, "period": {"30"}}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(strings.ReplaceAll(email, ":", "_"))
	return b.Seal(nil, nil, raw, id[:]), "otpauth://totp/" + label + "?" + params.Encode(), nil
}

func Open(key []byte, id uuid.UUID, sealed []byte) ([]byte, error) {
	b, err := box(key)
	if err != nil {
		return nil, err
	}
	if len(sealed) != 48 {
		return nil, errors.New("invalid ciphertext")
	}
	return b.Open(nil, nil, sealed, id[:])
}

// Match checks every candidate even when one already matched.
func Match(raw []byte, code string, now time.Time, last int64) (int64, bool) {
	secret := base32.StdEncoding.EncodeToString(raw)
	return matchWindow(code, now.Unix()/30, last, func(step uint64) (string, error) { return hotp.GenerateCode(secret, step) })
}

func matchWindow(code string, current, last int64, generate func(uint64) (string, error)) (int64, bool) {
	best := last
	for step := current - 1; step <= current+1; step++ {
		if step < 0 {
			continue
		}
		expected, err := generate(uint64(step))
		if err == nil && subtle.ConstantTimeCompare([]byte(code), []byte(expected)) == 1 && step > best {
			best = step
		}
	}
	return best, best > last
}

const alphabet = "0123456789abcdefghjkmnpqrstvwxyz"

func Hash(value string) ([32]byte, bool) {
	if len(value) > 64 {
		return [32]byte{}, false
	}
	var normalized []byte
	for i := range len(value) {
		c := value[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch c {
		case ' ', '-':
			continue
		case 'o':
			c = '0'
		case 'i', 'l':
			c = '1'
		}
		if !strings.ContainsRune(alphabet, rune(c)) {
			return [32]byte{}, false
		}
		normalized = append(normalized, c)
	}
	return sha256.Sum256(normalized), len(normalized) == 10 || len(normalized) == 20
}

func Codes() ([]string, [][32]byte) {
	var codes []string
	var hashes [][32]byte
	seen := map[[32]byte]bool{}
	for len(codes) < 10 {
		var raw [20]byte
		rand.Read(raw[:])
		var v strings.Builder
		for i, b := range raw {
			if i > 0 && i%5 == 0 {
				v.WriteByte('-')
			}
			v.WriteByte(alphabet[b&31])
		}
		code := v.String()
		h, _ := Hash(code)
		if !seen[h] {
			seen[h] = true
			codes = append(codes, code)
			hashes = append(hashes, h)
		}
	}
	return codes, hashes
}
