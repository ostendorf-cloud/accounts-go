// SPDX-License-Identifier: Apache-2.0

// Package sealed protects credentials with AES-256-GCM and a random nonce.
package sealed

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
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

// Seal authenticates data and prefixes the ciphertext with the nonce.
func Seal(key, plaintext, data []byte) ([]byte, error) {
	b, err := box(key)
	if err != nil {
		return nil, err
	}
	return b.Seal(nil, nil, plaintext, data), nil
}

// Open checks the ciphertext and associated data before returning plaintext.
func Open(key, ciphertext, data []byte) ([]byte, error) {
	b, err := box(key)
	if err != nil {
		return nil, err
	}
	if len(ciphertext) < b.Overhead() {
		return nil, errors.New("invalid ciphertext")
	}
	return b.Open(nil, nil, ciphertext, data)
}
