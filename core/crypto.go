package core

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"runtime"
	"runtime/secret"

	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
)

// Overhead is the size by which the ciphertext exceeds the plaintext.
const Overhead int = chacha20poly1305.Overhead + chacha20poly1305.NonceSizeX // auth (16) + nonce (24)

// ErrInvalidKeyLength is returned when attempting to encrypt or decrypt with a key that is not exactly 32 bytes in size.
var ErrInvalidKeyLength = errors.New("<memguard::core::ErrInvalidKeyLength> key must be exactly 32 bytes")

// ErrBufferTooSmall is returned when the decryption function, Open, is given an output buffer that is too small to hold the plaintext. In practice the plaintext will be Overhead bytes smaller than the ciphertext returned by the encryption function, Seal.
var ErrBufferTooSmall = errors.New("<memguard::core::ErrBufferTooSmall> the given buffer is too small to hold the plaintext")

// ErrDecryptionFailed is returned when the attempted decryption fails. This can occur if the given key is incorrect or if the ciphertext is invalid.
var ErrDecryptionFailed = errors.New("<memguard::core::ErrDecryptionFailed> decryption failed: key is wrong or ciphertext is corrupt")

// Encrypt takes a plaintext message and a 32 byte key and returns an authenticated ciphertext.
func Encrypt(plaintext, key []byte) ([]byte, error) {
	// Check the length of the key is correct.
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKeyLength
	}

	var ciphertext []byte
	secret.Do(func() {
		// Initialize XChaCha20-Poly1305 AEAD cipher.
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			Panic(err)
		}

		// Allocate space for and generate a nonce value.
		var nonce [chacha20poly1305.NonceSizeX]byte
		if err := Scramble(nonce[:]); err != nil {
			Panic(err)
		}

		// Encrypt plaintext and append the result to nonce.
		ciphertext = aead.Seal(nonce[:], nonce[:], plaintext, nil)
	})

	return ciphertext, nil
}

/*
Decrypt decrypts a given ciphertext with a given 32 byte key and writes the result to the start of a given buffer.

The buffer must be large enough to contain the decrypted data. This is in practice Overhead bytes less than the length of the ciphertext returned by the Seal function above. This value is the size of the nonce plus the size of the Poly1305 authenticator.

The size of the decrypted data is returned.
*/
func Decrypt(ciphertext, key []byte, output []byte) (int, error) {
	// Check the length of the key is correct.
	if len(key) != chacha20poly1305.KeySize {
		return 0, ErrInvalidKeyLength
	}

	// Check the capacity of the given output buffer.
	if cap(output) < (len(ciphertext) - Overhead) {
		return 0, ErrBufferTooSmall
	}

	var (
		n  int
		ok bool
	)

	secret.Do(func() {
		// Initialize XChaCha20-Poly1305 AEAD cipher.
		aead, err := chacha20poly1305.NewX(key)
		if err != nil {
			Panic(err)
		}

		// Extract nonce and encrypted payload.
		nonce := ciphertext[:chacha20poly1305.NonceSizeX]
		encryptedData := ciphertext[chacha20poly1305.NonceSizeX:]

		// Decrypt and authenticate the ciphertext.
		m, err := aead.Open(nil, nonce, encryptedData, nil)
		if err == nil { // Decryption successful.
			Move(output[:cap(output)], m) // Move plaintext to given output buffer.
			n = len(m)                    // Store length of decrypted plaintext.
			ok = true
		}
	})

	if ok {
		return n, nil // Return length of decrypted plaintext.
	}

	// Decryption unsuccessful. Either the key was wrong or the authentication failed.
	return 0, ErrDecryptionFailed
}

// Hash implements a cryptographic hash function using Blake2b.
func Hash(b []byte) []byte {
	var res []byte
	secret.Do(func() {
		h := blake2b.Sum256(b)
		res = make([]byte, len(h))
		copy(res, h[:])
	})
	return res
}

// Scramble fills a given buffer with cryptographically-secure random bytes.
func Scramble(buf []byte) error {
	if _, err := rand.Read(buf); err != nil {
		return err
	}

	// See Wipe
	runtime.KeepAlive(buf)
	return nil
}

// Wipe takes a buffer and wipes it with zeroes.
func Wipe(buf []byte) {
	clear(buf)

	// This should keep buf's backing array live and thus prevent dead store
	// elimination, according to discussion at
	// https://github.com .
	runtime.KeepAlive(buf)
}

// Copy is identical to Go's builtin copy function except the copying is done in constant time. This is to mitigate against side-channel attacks.
func Copy(dst, src []byte) {
	if len(dst) > len(src) {
		subtle.ConstantTimeCopy(1, dst[:len(src)], src)
	} else if len(dst) < len(src) {
		subtle.ConstantTimeCopy(1, dst, src[:len(dst)])
	} else {
		subtle.ConstantTimeCopy(1, dst, src)
	}
}

// Move is identical to Copy except it wipes the source buffer after the copy operation is executed.
func Move(dst, src []byte) {
	Copy(dst, src)
	Wipe(src)
}

// Equal does a constant-time comparison of two byte slices. This is to mitigate against side-channel attacks.
func Equal(x, y []byte) bool {
	return subtle.ConstantTimeCompare(x, y) == 1
}
