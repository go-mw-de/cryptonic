// # Key Derivation Function

package cryptonic

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

// Supported key derivation functions.
const (
	KDFPBKDF2   = "pbkdf2"
	KDFArgon2i  = "argon2i"
	KDFArgon2id = "argon2id"

	// kdfLegacyPBKDF2 is the historic misspelling of KDFPBKDF2. It was written
	// into encrypted key files, so it is still accepted when reading.
	kdfLegacyPBKDF2 = "pkbdf2"
)

// ErrUnsupportedKDF is returned for an unknown key derivation function.
var ErrUnsupportedKDF = errors.New("unsupported key derivation function")

// KeyDerive derives a 32 byte key from passphrase with a fresh random salt
// and returns both. Keep the salt: the same key cannot be derived without it.
func KeyDerive(passphrase string) (key []byte, salt string, err error) {
	salt = Salt(16)
	key, err = DeriveKey(KDFPBKDF2, passphrase, salt)
	return key, salt, err
}

// DeriveKey derives a 32 byte key from passphrase and salt with the named KDF
// (KDFPBKDF2, KDFArgon2i or KDFArgon2id). The salt is used as its raw string
// bytes.
func DeriveKey(kdf, passphrase, salt string) ([]byte, error) {
	p := []byte(passphrase)
	s := []byte(salt)
	switch kdf {
	case KDFPBKDF2, kdfLegacyPBKDF2:
		return PBKDF2DeriveKey(p, s), nil
	case KDFArgon2i:
		return Argon2iDeriveKey(p, s), nil
	case KDFArgon2id:
		return Argon2idDeriveKey(p, s), nil
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedKDF, kdf)
	}
}

// Argon2iDeriveKey: t=5, m=256 MiB, p=4.
func Argon2iDeriveKey(p, s []byte) []byte {
	return argon2.Key(p, s, 5, 256*1024, 4, 32)
}

// Argon2idDeriveKey: t=2, m=512 MiB, p=4. These parameters are heavy; they
// suit key files and command line tools, not a request path (see
// [HashPassword]).
func Argon2idDeriveKey(p, s []byte) []byte {
	return argon2.IDKey(p, s, 2, 512*1024, 4, 32)
}

// PBKDF2DeriveKey: HMAC-SHA256, 100000 rounds.
func PBKDF2DeriveKey(p, s []byte) []byte {
	return pbkdf2.Key(p, s, 100000, 32, sha256.New)
}
