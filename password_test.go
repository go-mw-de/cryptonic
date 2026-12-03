package cryptonic_test

import (
	"strings"
	"testing"

	"github.com/matryer/is"
	"go-mw.de/pkg/cryptonic"
)

// The legacy format must never change: hashes are stored in production.
func TestPWHashFrozen(t *testing.T) {
	is := is.New(t)
	is.Equal(cryptonic.PWHash(testData["pass"], testData["salt"]), testData["pbkdf2"])
}

func TestPWCheck(t *testing.T) {
	is := is.New(t)
	h := cryptonic.PWHash("secret", "salt")
	is.True(cryptonic.PWCheck("secret", h, "salt"))
	is.True(!cryptonic.PWCheck("wrong", h, "salt"))
	is.True(!cryptonic.PWCheck("secret", h, "other salt"))
	is.True(!cryptonic.PWCheck("secret", "", "salt"))
}

func TestHashPasswordRoundtrip(t *testing.T) {
	is := is.New(t)
	h, err := cryptonic.HashPassword("correct horse")
	is.NoErr(err)
	is.True(cryptonic.IsPasswordHash(h))
	is.True(strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$"))

	ok, rehash, err := cryptonic.VerifyPassword("correct horse", h)
	is.NoErr(err)
	is.True(ok)
	is.True(!rehash)

	ok, _, err = cryptonic.VerifyPassword("battery staple", h)
	is.NoErr(err)
	is.True(!ok)
}

func TestHashPasswordSalted(t *testing.T) {
	is := is.New(t)
	a, _ := cryptonic.HashPassword("same")
	b, _ := cryptonic.HashPassword("same")
	is.True(a != b)
}

func TestVerifyPasswordNeedsRehash(t *testing.T) {
	is := is.New(t)
	// Valid hash of "pw" made with weaker parameters (m=8 KiB, t=1, p=1).
	h := "$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzb21lc2FsdA$" + weakHash(t)
	ok, rehash, err := cryptonic.VerifyPassword("pw", h)
	is.NoErr(err)
	is.True(ok)
	is.True(rehash)
}

func weakHash(t *testing.T) string {
	t.Helper()
	// argon2id("pw", "somesaltsomesalt", t=1, m=8, p=1, 32 bytes), precomputed.
	return "GEKTZ6+jqojYxQOtOj7itFMizoftELlaFdxqX0hTq5U"
}

func TestVerifyPasswordMalformed(t *testing.T) {
	is := is.New(t)
	for _, h := range []string{
		"",
		"plainhash",
		"$argon2id$",
		"$argon2i$v=19$m=8,t=1,p=1$c29tZXNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=18$m=8,t=1,p=1$c29tZXNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=0,t=1,p=1$c29tZXNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=4000000,t=1,p=1$c29tZXNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=8,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=8,t=1,p=1$c29tZXNhbHRzYWx0$c2hvcnQ",
	} {
		ok, _, err := cryptonic.VerifyPassword("pw", h)
		is.True(!ok)
		is.True(err != nil)
	}
}

func TestIsPasswordHash(t *testing.T) {
	is := is.New(t)
	is.True(!cryptonic.IsPasswordHash(cryptonic.PWHash("a", "b")))
}
