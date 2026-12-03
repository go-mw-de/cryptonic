// # Asymmetric

package cryptonic

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// Anonymous public-key encryption.

// AsymmetricEncrypt encrypts plaintext for the owner of pk (RSA-OAEP, SHA-256).
// The plaintext is limited to the key size minus padding, so use it for small
// values such as symmetric keys.
func AsymmetricEncrypt(plaintext []byte, pk *rsa.PublicKey) ([]byte, error) {
	return RSAEncrypt(pk, plaintext)
}

// AsymmetricDecrypt reverses [AsymmetricEncrypt].
func AsymmetricDecrypt(ciphertext []byte, sk *rsa.PrivateKey) ([]byte, error) {
	return RSADecrypt(sk, ciphertext)
}

// AsymmetricSign signs message (RSA-PSS over its SHA-256 hash) and returns the
// signature.
func AsymmetricSign(message []byte, sk *rsa.PrivateKey) ([]byte, error) {
	_, sig, err := RSASign(sk, message)
	return sig, err
}

// AsymmetricVerify reports whether signature is a valid [AsymmetricSign]
// signature of message made with the key belonging to pk.
func AsymmetricVerify(message []byte, pk *rsa.PublicKey, signature []byte) bool {
	sum := sha256.Sum256(message)
	return RSAVerify(pk, sum[:], signature)
}

// # RSA

// RSAEncryptedPrivateKey is the on-disk form of a passphrase protected RSA
// private key.
type RSAEncryptedPrivateKey struct {
	Cipher     string
	KDF        string
	Salt       string
	Privatekey []byte
}

// UnmarshalJSON also reads files written with the old misspelled "Chiper" field.
func (k *RSAEncryptedPrivateKey) UnmarshalJSON(b []byte) error {
	type plain RSAEncryptedPrivateKey
	aux := struct {
		*plain
		Chiper string
	}{plain: (*plain)(k)}
	if err := json.Unmarshal(b, &aux); err != nil {
		return err
	}
	if k.Cipher == "" {
		k.Cipher = aux.Chiper
	}
	return nil
}

// ### RSA En-/Decryption

// RSAEncrypt encrypts msg with RSA-OAEP (SHA-256).
func RSAEncrypt(key *rsa.PublicKey, msg []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("rsa: nil public key")
	}
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, key, msg, nil)
}

// RSADecrypt decrypts an [RSAEncrypt] ciphertext.
func RSADecrypt(key *rsa.PrivateKey, msg []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("rsa: nil private key")
	}
	return rsa.DecryptOAEP(sha256.New(), rand.Reader, key, msg, nil)
}

// ### RSA Sign and Verify

// RSASign hashes msg with SHA-256 and signs the hash with RSA-PSS. It returns
// the hash sum and the signature.
func RSASign(key *rsa.PrivateKey, msg []byte) (msgHashSum, sig []byte, err error) {
	if key == nil {
		return nil, nil, errors.New("rsa: nil private key")
	}
	sum := sha256.Sum256(msg)
	sig, err = rsa.SignPSS(rand.Reader, key, crypto.SHA256, sum[:], nil)
	if err != nil {
		return nil, nil, err
	}
	return sum[:], sig, nil
}

// RSAVerify checks an RSA-PSS signature against an already computed SHA-256
// hash sum. To verify a message use [AsymmetricVerify], which hashes it first.
func RSAVerify(key *rsa.PublicKey, msgHashSum, sig []byte) bool {
	if key == nil {
		return false
	}
	return rsa.VerifyPSS(key, crypto.SHA256, msgHashSum, sig, nil) == nil
}

// ### RSA Key handling

// RSAGenKeyPair generates a new RSA key pair of keySize bits.
func RSAGenKeyPair(keySize int) (*rsa.PrivateKey, *rsa.PublicKey, error) {
	priv, err := rsa.GenerateKey(rand.Reader, keySize)
	if err != nil {
		return nil, nil, err
	}
	return priv, &priv.PublicKey, nil
}

// Key files: <base>.json holds the encrypted private key, <base>.pub.json the
// public key.
func keyFileNames(filebasename string) (priv, pub string) {
	return filebasename + ".json", filebasename + ".pub.json"
}

// RSARegenPubKey rewrites <base>.pub.json from the private key in <base>.json.
func RSARegenPubKey(filebasename string, passphrase string) error {
	fPriv, fPub := keyFileNames(filebasename)
	priv, err := RSAReadEncryptedPrivateKey(fPriv, passphrase)
	if err != nil {
		return err
	}
	return RSAWritePublicKey(fPub, &priv.PublicKey)
}

// RSAWriteKeyPair writes <base>.pub.json and the passphrase protected
// <base>.json.
func RSAWriteKeyPair(filebasename string, priv *rsa.PrivateKey, pub *rsa.PublicKey, passphrase string) error {
	fPriv, fPub := keyFileNames(filebasename)
	if err := RSAWritePublicKey(fPub, pub); err != nil {
		return err
	}
	return RSAWriteEncryptedPrivateKey(fPriv, passphrase, priv)
}

// RSAWriteEncryptedPrivateKey encrypts priv with a key derived from
// passphrase (Argon2id, [DefaultCipher]) and writes it to fn with mode 0600.
func RSAWriteEncryptedPrivateKey(fn, passphrase string, priv *rsa.PrivateKey) error {
	pt, err := json.Marshal(priv)
	if err != nil {
		return fmt.Errorf("encoding private key: %w", err)
	}
	salt := Salt(16)
	key, err := DeriveKey(KDFArgon2id, passphrase, salt)
	if err != nil {
		return err
	}
	ct, err := Encrypt(DefaultCipher, key, pt)
	if err != nil {
		return err
	}
	return writeJSONFile(fn, 0o600, RSAEncryptedPrivateKey{
		Cipher:     DefaultCipher,
		KDF:        KDFArgon2id,
		Salt:       salt,
		Privatekey: ct,
	})
}

// RSAWritePublicKey writes pub to fn as JSON.
func RSAWritePublicKey(fn string, pub *rsa.PublicKey) error {
	return writeJSONFile(fn, 0o644, pub)
}

func writeJSONFile(fn string, perm os.FileMode, v any) (err error) {
	f, err := os.OpenFile(fn, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// RSAReadKeyPair reads <base>.pub.json and the encrypted <base>.json.
func RSAReadKeyPair(filebasename string, passphrase string) (sk *rsa.PrivateKey, pk *rsa.PublicKey, err error) {
	fPriv, fPub := keyFileNames(filebasename)
	pk, err = RSAReadPublicKey(fPub)
	if err != nil {
		return nil, nil, err
	}
	sk, err = RSAReadEncryptedPrivateKey(fPriv, passphrase)
	if err != nil {
		return nil, nil, err
	}
	return sk, pk, nil
}

// RSAReadEncryptedPrivateKey reads and decrypts a private key file. A wrong
// passphrase is reported as an error.
func RSAReadEncryptedPrivateKey(fn, passphrase string) (*rsa.PrivateKey, error) {
	var enc RSAEncryptedPrivateKey
	if err := readJSONFile(fn, &enc); err != nil {
		return nil, err
	}
	key, err := DeriveKey(enc.KDF, passphrase, enc.Salt)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fn, err)
	}
	pt, err := Decrypt(enc.Cipher, key, enc.Privatekey)
	if err != nil {
		return nil, fmt.Errorf("%s: wrong passphrase or damaged file: %w", fn, err)
	}
	priv := &rsa.PrivateKey{}
	if err := json.Unmarshal(pt, priv); err != nil {
		return nil, fmt.Errorf("%s: decoding private key: %w", fn, err)
	}
	return checkPrivateKey(fn, priv)
}

// RSAReadPrivateKey reads an unencrypted private key file.
func RSAReadPrivateKey(fn string) (*rsa.PrivateKey, error) {
	priv := &rsa.PrivateKey{}
	if err := readJSONFile(fn, priv); err != nil {
		return nil, err
	}
	return checkPrivateKey(fn, priv)
}

// RSAReadPublicKey reads a public key file.
func RSAReadPublicKey(fn string) (*rsa.PublicKey, error) {
	key := &rsa.PublicKey{}
	if err := readJSONFile(fn, key); err != nil {
		return nil, err
	}
	if key.N == nil || key.E == 0 {
		return nil, fmt.Errorf("%s: not a public key", fn)
	}
	return key, nil
}

func checkPrivateKey(fn string, priv *rsa.PrivateKey) (*rsa.PrivateKey, error) {
	if priv.N == nil || priv.D == nil || len(priv.Primes) < 2 {
		return nil, fmt.Errorf("%s: not a private key", fn)
	}
	if err := priv.Validate(); err != nil {
		return nil, fmt.Errorf("%s: invalid private key: %w", fn, err)
	}
	priv.Precompute()
	return priv, nil
}

func readJSONFile(fn string, v any) error {
	f, err := os.Open(fn)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := json.NewDecoder(f).Decode(v); err != nil {
		return fmt.Errorf("%s: %w", fn, err)
	}
	return nil
}
