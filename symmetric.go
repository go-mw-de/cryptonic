// # Symmetric

package cryptonic

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// Supported ciphers.
const (
	CipherAESGCM            = "aesgcm"
	CipherXChaCha20Poly1305 = "xchacha20poly1305"

	// DefaultCipher is used by SymmetricSeal, Seal and key files.
	DefaultCipher = CipherXChaCha20Poly1305
)

var (
	// ErrUnsupportedCipher is returned for an unknown cipher name.
	ErrUnsupportedCipher = errors.New("unsupported cipher")
	// ErrCiphertextTooShort is returned if the input cannot even hold a nonce and tag.
	ErrCiphertextTooShort = errors.New("ciphertext too short")
)

// Use AEAD terminology: Seal == encrypt, Open == decrypt.

// SymmetricSeal encrypts plaintext with [DefaultCipher]. The random nonce is
// prepended to the result.
func SymmetricSeal(plaintext, key []byte) ([]byte, error) {
	return Encrypt(DefaultCipher, key, plaintext)
}

// SymmetricOpen reverses [SymmetricSeal].
func SymmetricOpen(ciphertext, key []byte) ([]byte, error) {
	return Decrypt(DefaultCipher, key, ciphertext)
}

// Encrypt encrypts msg with the named cipher and a fresh random nonce, which
// is prepended to the result.
func Encrypt(cipherType string, key, msg []byte) ([]byte, error) {
	aead, err := newAEAD(cipherType, key)
	if err != nil {
		return nil, err
	}
	// Random nonces: do not use more than 2^32 messages with one AES-GCM key.
	nonce := Nonce(aead.NonceSize())
	// Seal appends to its first argument, so the nonce travels with the data.
	return aead.Seal(nonce, nonce, msg, nil), nil
}

// Decrypt reverses [Encrypt]. It fails if msg is malformed or was modified.
func Decrypt(cipherType string, key, msg []byte) ([]byte, error) {
	aead, err := newAEAD(cipherType, key)
	if err != nil {
		return nil, err
	}
	if len(msg) < aead.NonceSize()+aead.Overhead() {
		return nil, ErrCiphertextTooShort
	}
	nonce, ct := msg[:aead.NonceSize()], msg[aead.NonceSize():]
	pt, err := aead.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("decrypting: %w", err)
	}
	return pt, nil
}

// AESEncrypt is Encrypt with AES-GCM (16, 24 or 32 byte key).
func AESEncrypt(key, msg []byte) ([]byte, error) { return Encrypt(CipherAESGCM, key, msg) }

// AESDecrypt is Decrypt with AES-GCM.
func AESDecrypt(key, msg []byte) ([]byte, error) { return Decrypt(CipherAESGCM, key, msg) }

// XCPEncrypt is Encrypt with XChaCha20-Poly1305 (32 byte key).
func XCPEncrypt(key, msg []byte) ([]byte, error) { return Encrypt(CipherXChaCha20Poly1305, key, msg) }

// XCPDecrypt is Decrypt with XChaCha20-Poly1305.
func XCPDecrypt(key, msg []byte) ([]byte, error) { return Decrypt(CipherXChaCha20Poly1305, key, msg) }

func newAEAD(cipherType string, key []byte) (cipher.AEAD, error) {
	switch cipherType {
	case CipherAESGCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case CipherXChaCha20Poly1305:
		return chacha20poly1305.NewX(key)
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedCipher, cipherType)
	}
}
