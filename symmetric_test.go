package cryptonic_test

import (
	"testing"

	"github.com/matryer/is"
	"go-mw.de/pkg/cryptonic"
)

func TestSealOpen(t *testing.T) {
	is := is.New(t)
	secret := cryptonic.RandomString(32)
	ct, err := cryptonic.Seal("hello", secret)
	is.NoErr(err)
	pt, err := cryptonic.Open(ct, secret)
	is.NoErr(err)
	is.Equal(pt, "hello")
}

func TestOpenFailures(t *testing.T) {
	is := is.New(t)
	ct, err := cryptonic.Seal("hello", "secret")
	is.NoErr(err)

	_, err = cryptonic.Open(ct, "other secret")
	is.True(err != nil)

	// flip one character inside the ciphertext
	bad := []byte(ct)
	bad[len(bad)/2] ^= 1
	_, err = cryptonic.Open(string(bad), "secret")
	is.True(err != nil)

	for _, in := range []string{"", "AAAA", "not base64!!", ct[:10]} {
		_, err = cryptonic.Open(in, "secret") // must not panic
		is.True(err != nil)
	}
}

func TestEncryptDecryptCiphers(t *testing.T) {
	is := is.New(t)
	key := cryptonic.Nonce(32)
	for _, c := range []string{cryptonic.CipherAESGCM, cryptonic.CipherXChaCha20Poly1305} {
		ct, err := cryptonic.Encrypt(c, key, []byte("msg"))
		is.NoErr(err)
		pt, err := cryptonic.Decrypt(c, key, ct)
		is.NoErr(err)
		is.Equal(pt, []byte("msg"))

		_, err = cryptonic.Decrypt(c, key, ct[:5])
		is.Equal(err, cryptonic.ErrCiphertextTooShort)
		_, err = cryptonic.Decrypt(c, cryptonic.Nonce(32), ct)
		is.True(err != nil)
	}
}

func TestEncryptBadInput(t *testing.T) {
	is := is.New(t)
	_, err := cryptonic.Encrypt("rot13", cryptonic.Nonce(32), []byte("x"))
	is.True(err != nil)
	_, err = cryptonic.Encrypt(cryptonic.CipherAESGCM, cryptonic.Nonce(5), []byte("x"))
	is.True(err != nil)
	_, err = cryptonic.SymmetricOpen(nil, cryptonic.Nonce(32))
	is.True(err != nil)
}
