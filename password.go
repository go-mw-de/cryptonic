// # Password storage

package cryptonic

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

// Cost parameters for new password hashes (OWASP minimum for Argon2id). They
// are stored inside every hash, so they can be raised later; [VerifyPassword]
// then reports old hashes via its needsRehash result.
const (
	passwordTime    uint32 = 2
	passwordMemory  uint32 = 19 * 1024 // KiB
	passwordThreads uint8  = 1
	passwordKeyLen         = 32
	passwordSaltLen        = 16

	// Upper bounds for parameters read from a stored hash, so a corrupted or
	// hostile value cannot make a login exhaust the server.
	maxPasswordMemory  uint32 = 1 << 20 // KiB (1 GiB)
	maxPasswordTime    uint32 = 16
	maxPasswordThreads uint8  = 16
)

const passwordPrefix = "$argon2id$"

// ErrInvalidHash is returned when an encoded password hash cannot be parsed.
var ErrInvalidHash = errors.New("invalid password hash")

// HashPassword hashes password with Argon2id and a random salt and returns a
// self-describing string in the PHC format:
//
//	$argon2id$v=19$m=19456,t=2,p=1$<salt>$<hash>
//
// The salt and all parameters are part of the string, so it is the only value
// that has to be stored.
func HashPassword(password string) (string, error) {
	salt := Nonce(passwordSaltLen)
	key := argon2.IDKey([]byte(password), salt, passwordTime, passwordMemory, passwordThreads, passwordKeyLen)
	return fmt.Sprintf("%sv=%d$m=%d,t=%d,p=%d$%s$%s",
		passwordPrefix, argon2.Version, passwordMemory, passwordTime, passwordThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// IsPasswordHash reports whether s looks like a [HashPassword] value, as
// opposed to a legacy [PWHash] value.
func IsPasswordHash(s string) bool {
	return strings.HasPrefix(s, passwordPrefix)
}

// VerifyPassword checks password against an encoded [HashPassword] value in
// constant time. A wrong password is ok == false with a nil error; err is only
// set if encoded is malformed.
//
// needsRehash is true if the hash was made with weaker parameters than the
// current ones; after a successful login the caller should store a fresh
// [HashPassword] result.
func VerifyPassword(password, encoded string) (ok, needsRehash bool, err error) {
	// "", "argon2id", "v=19", "m=..,t=..,p=..", salt, hash
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, false, ErrInvalidHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, false, fmt.Errorf("%w: unsupported version", ErrInvalidHash)
	}
	var memory, time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return false, false, fmt.Errorf("%w: parameters", ErrInvalidHash)
	}
	if memory == 0 || time == 0 || threads == 0 ||
		memory > maxPasswordMemory || time > maxPasswordTime || threads > maxPasswordThreads {
		return false, false, fmt.Errorf("%w: parameters out of range", ErrInvalidHash)
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 8 {
		return false, false, fmt.Errorf("%w: salt", ErrInvalidHash)
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) < 16 || len(want) > 64 {
		return false, false, fmt.Errorf("%w: hash", ErrInvalidHash)
	}

	got := argon2.IDKey([]byte(password), salt, time, memory, threads, uint32(len(want)))
	if subtle.ConstantTimeCompare(got, want) != 1 {
		return false, false, nil
	}
	needsRehash = memory != passwordMemory || time != passwordTime ||
		threads != passwordThreads || len(want) != passwordKeyLen || len(salt) != passwordSaltLen
	return true, needsRehash, nil
}
