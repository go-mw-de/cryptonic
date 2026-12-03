package cryptonic_test

import (
	"encoding/base64"
	"testing"

	"github.com/matryer/is"
	"go-mw.de/pkg/cryptonic"
)

var kdfTypes = []string{cryptonic.KDFPBKDF2, cryptonic.KDFArgon2i, cryptonic.KDFArgon2id}

// Frozen test vectors: stored hashes and key files depend on them.
var testData = map[string]string{
	"pass":     "bH/Kj/wXOd3wpLxSjwDVbw",
	"salt":     "IFKaEo/lCHkwdGaa+KUpJg",
	"pbkdf2":   "R9NQ5n9+e6oPNCxK0ZJtG0A/FqmjAxmlToQWXhfxzJE",
	"argon2i":  "70dswc5MwPx8QIYp3HX2wQibBrVoKB3nTADGycFHcdc",
	"argon2id": "m1tr+1puYSrnXrFRNFsWFAm/1259tDNOgQKVfrXyp94",
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.RawStdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDeriveKey(t *testing.T) {
	is := is.New(t)
	for _, v := range kdfTypes {
		key, err := cryptonic.DeriveKey(v, testData["pass"], testData["salt"])
		is.NoErr(err)
		is.Equal(key, decode(t, testData[v]))
	}
}

// The KDF name used to be misspelled "pkbdf2" and is stored in key files.
func TestDeriveKeyLegacyPBKDF2Name(t *testing.T) {
	is := is.New(t)
	key, err := cryptonic.DeriveKey("pkbdf2", testData["pass"], testData["salt"])
	is.NoErr(err)
	is.Equal(key, decode(t, testData["pbkdf2"]))
}

func TestDeriveKeyUnsupported(t *testing.T) {
	is := is.New(t)
	_, err := cryptonic.DeriveKey("md5", "a", "b")
	is.True(err != nil)
}

func TestKeyDerive(t *testing.T) {
	is := is.New(t)
	key, salt, err := cryptonic.KeyDerive("pass")
	is.NoErr(err)
	again, err := cryptonic.DeriveKey(cryptonic.KDFPBKDF2, "pass", salt)
	is.NoErr(err)
	is.Equal(key, again)
}

func TestArgon2iDeriveKey(t *testing.T) {
	is := is.New(t)
	is.Equal(cryptonic.Argon2iDeriveKey([]byte(testData["pass"]), []byte(testData["salt"])), decode(t, testData["argon2i"]))
}

func TestArgon2idDeriveKey(t *testing.T) {
	is := is.New(t)
	is.Equal(cryptonic.Argon2idDeriveKey([]byte(testData["pass"]), []byte(testData["salt"])), decode(t, testData["argon2id"]))
}

func TestPBKDF2DeriveKey(t *testing.T) {
	is := is.New(t)
	is.Equal(cryptonic.PBKDF2DeriveKey([]byte(testData["pass"]), []byte(testData["salt"])), decode(t, testData["pbkdf2"]))
}
