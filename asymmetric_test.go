package cryptonic_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/matryer/is"
	"go-mw.de/pkg/cryptonic"
)

func TestSignVerify(t *testing.T) {
	is := is.New(t)
	sk, pk, err := cryptonic.RSAGenKeyPair(2048)
	is.NoErr(err)
	msg := []byte("transfer 10 EUR")
	sig, err := cryptonic.AsymmetricSign(msg, sk)
	is.NoErr(err)

	is.True(cryptonic.AsymmetricVerify(msg, pk, sig))
	// A different message must not verify (this used to return true).
	is.True(!cryptonic.AsymmetricVerify([]byte("transfer 10000 EUR"), pk, sig))

	bad := append([]byte(nil), sig...)
	bad[0] ^= 1
	is.True(!cryptonic.AsymmetricVerify(msg, pk, bad))

	// short / empty / nil input must not panic
	is.True(!cryptonic.AsymmetricVerify(msg, pk, nil))
	is.True(!cryptonic.AsymmetricVerify(msg, pk, []byte{1, 2, 3}))
	is.True(!cryptonic.AsymmetricVerify(msg, nil, sig))

	// signature from another key
	sk2, _, err := cryptonic.RSAGenKeyPair(2048)
	is.NoErr(err)
	sig2, err := cryptonic.AsymmetricSign(msg, sk2)
	is.NoErr(err)
	is.True(!cryptonic.AsymmetricVerify(msg, pk, sig2))
}

func TestEncryptDecryptRSA(t *testing.T) {
	is := is.New(t)
	sk, pk, err := cryptonic.RSAGenKeyPair(2048)
	is.NoErr(err)
	ct, err := cryptonic.AsymmetricEncrypt([]byte("key"), pk)
	is.NoErr(err)
	pt, err := cryptonic.AsymmetricDecrypt(ct, sk)
	is.NoErr(err)
	is.Equal(pt, []byte("key"))

	_, err = cryptonic.AsymmetricDecrypt(ct[:10], sk)
	is.True(err != nil)
	_, err = cryptonic.AsymmetricEncrypt(make([]byte, 1000), pk) // too long for OAEP
	is.True(err != nil)
}

func TestKeyFiles(t *testing.T) {
	is := is.New(t)
	base := filepath.Join(t.TempDir(), "rsa")
	sk, pk, err := cryptonic.RSAGenKeyPair(2048)
	is.NoErr(err)
	is.NoErr(cryptonic.RSAWriteKeyPair(base, sk, pk, "pass"))

	st, err := os.Stat(base + ".json")
	is.NoErr(err)
	is.Equal(st.Mode().Perm(), os.FileMode(0o600)) // private key is not world readable

	sk2, pk2, err := cryptonic.RSAReadKeyPair(base, "pass")
	is.NoErr(err)
	is.True(sk.Equal(sk2))
	is.True(pk.Equal(pk2))

	// the reloaded key is usable
	sig, err := cryptonic.AsymmetricSign([]byte("m"), sk2)
	is.NoErr(err)
	is.True(cryptonic.AsymmetricVerify([]byte("m"), pk, sig))

	_, _, err = cryptonic.RSAReadKeyPair(base, "wrong")
	is.True(err != nil)

	// regenerate the public key
	is.NoErr(os.Remove(base + ".pub.json"))
	is.NoErr(cryptonic.RSARegenPubKey(base, "pass"))
	pk3, err := cryptonic.RSAReadPublicKey(base + ".pub.json")
	is.NoErr(err)
	is.True(pk.Equal(pk3))
}

func TestReadKeyErrors(t *testing.T) {
	is := is.New(t)
	dir := t.TempDir()
	_, err := cryptonic.RSAReadPublicKey(filepath.Join(dir, "missing.json"))
	is.True(err != nil)

	bad := filepath.Join(dir, "bad.json")
	is.NoErr(os.WriteFile(bad, []byte("{not json"), 0o600))
	_, err = cryptonic.RSAReadPublicKey(bad)
	is.True(err != nil)
	_, err = cryptonic.RSAReadEncryptedPrivateKey(bad, "x")
	is.True(err != nil)

	empty := filepath.Join(dir, "empty.json")
	is.NoErr(os.WriteFile(empty, []byte("{}"), 0o600))
	_, err = cryptonic.RSAReadPublicKey(empty)
	is.True(err != nil)
	_, err = cryptonic.RSAReadPrivateKey(empty)
	is.True(err != nil)
}

// Key files written by older versions used the field name "Chiper" and the
// KDF name "pkbdf2".
func TestReadLegacyKeyFile(t *testing.T) {
	is := is.New(t)
	sk, _, err := cryptonic.RSAGenKeyPair(2048)
	is.NoErr(err)

	salt := cryptonic.Salt(16)
	key, err := cryptonic.DeriveKey("pkbdf2", "pass", salt)
	is.NoErr(err)
	pt, err := jsonMarshal(sk)
	is.NoErr(err)
	ct, err := cryptonic.Encrypt("xchacha20poly1305", key, pt)
	is.NoErr(err)

	legacy := struct {
		Chiper, KDF, Salt string
		Privatekey        []byte
	}{"xchacha20poly1305", "pkbdf2", salt, ct}
	data, err := jsonMarshal(legacy)
	is.NoErr(err)
	fn := filepath.Join(t.TempDir(), "legacy.json")
	is.NoErr(os.WriteFile(fn, data, 0o600))

	got, err := cryptonic.RSAReadEncryptedPrivateKey(fn, "pass")
	is.NoErr(err)
	is.True(sk.Equal(got))
}
