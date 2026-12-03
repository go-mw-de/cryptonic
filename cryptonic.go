// Package cryptonic is a small, opinionated wrapper around Go's crypto
// primitives: password hashing, key derivation, authenticated symmetric
// encryption (XChaCha20-Poly1305, AES-GCM) and RSA (OAEP encryption, PSS
// signatures, passphrase protected key files).
//
// It started as a learning project and has not been independently audited.
// For password storage prefer [HashPassword] and [VerifyPassword]; [PWHash]
// and [PWCheck] are kept for hashes that already exist.
package cryptonic

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
)

// sealSalt is the fixed KDF salt used by [Seal] and [Open]. It is part of the
// ciphertext format, so it must never change. See [Seal] for what this means.
const sealSalt = "Shared Secret, No Salt needed"

// PWHash derives a password hash with PBKDF2-HMAC-SHA256 (100000 rounds) and
// returns it Base64 (raw, standard alphabet) encoded. The salt is used as its
// raw string bytes.
//
// The output format is frozen: stored hashes must stay verifiable. It carries
// no parameters, so it cannot be upgraded in place; new code should use
// [HashPassword].
func PWHash(pass, salt string) string {
	return base64.RawStdEncoding.EncodeToString(PBKDF2DeriveKey([]byte(pass), []byte(salt)))
}

// PWCheck reports whether pw hashed with salt equals pwc (a [PWHash] value).
// The comparison runs in constant time.
func PWCheck(pw, pwc, salt string) bool {
	return subtle.ConstantTimeCompare([]byte(PWHash(pw, salt)), []byte(pwc)) == 1
}

// RandomString returns size random bytes, Base64 (raw, standard alphabet) encoded.
func RandomString(size int) string {
	return base64.RawStdEncoding.EncodeToString(Nonce(size))
}

// Salt returns a random salt of size bytes, Base64 encoded.
func Salt(size int) string {
	return RandomString(size)
}

// Seal encrypts plaintext with a key derived from secret and returns the
// Base64 encoded result (nonce and ciphertext).
//
// The key is derived with PBKDF2 and a fixed salt, so the same secret always
// yields the same key. That is fine for a random, high-entropy shared secret
// (a pre-shared key) and not for a human chosen password.
func Seal(plaintext, secret string) (string, error) {
	key, err := DeriveKey(KDFPBKDF2, secret, sealSalt)
	if err != nil {
		return "", err
	}
	ct, err := SymmetricSeal([]byte(plaintext), key)
	if err != nil {
		return "", err
	}
	return base64.RawStdEncoding.EncodeToString(ct), nil
}

// Open reverses [Seal]. It returns an error if ciphertext is malformed, was
// tampered with or was sealed with a different secret.
func Open(ciphertext, secret string) (string, error) {
	ct, err := base64.RawStdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}
	key, err := DeriveKey(KDFPBKDF2, secret, sealSalt)
	if err != nil {
		return "", err
	}
	pt, err := SymmetricOpen(ct, key)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// Nonce returns size cryptographically secure random bytes. Since Go 1.24
// crypto/rand cannot fail: it terminates the program if the system source of
// randomness is unusable.
func Nonce(size int) []byte {
	nonce := make([]byte, size)
	_, _ = rand.Read(nonce)
	return nonce
}
