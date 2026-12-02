// Annotated test file for go-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
package sealer

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/nacl/secretbox"
)

func zeroNonce(key, plaintext []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	// ruleid: go-crypto-gcm-nonce-reuse
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func literalNonce(aead cipher.AEAD, plaintext []byte) []byte {
	// ruleid: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, []byte("fixed-nonce!"), plaintext, nil)
}

func inlineZero(aead cipher.AEAD, plaintext []byte) []byte {
	// ruleid: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, make([]byte, aead.NonceSize()), plaintext, nil)
}

func literalVar(key, plaintext []byte) []byte {
	aead, _ := chacha20poly1305.New(key)
	nonce := []byte("123456789012")
	// ruleid: go-crypto-gcm-nonce-reuse
	ct := aead.Seal(nil, nonce, plaintext, nil)
	return ct
}

func arrayNonce(aead cipher.AEAD, plaintext []byte) []byte {
	var nonce [12]byte
	// ruleid: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce[:], plaintext, nil)
}

// --- safe shapes ---

func randomNonce(key, plaintext []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// ok: go-crypto-gcm-nonce-reuse
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func randRead(aead cipher.AEAD, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

func assignedErr(aead cipher.AEAD, plaintext []byte) ([]byte, error) {
	var err error
	nonce := make([]byte, aead.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nonce, nonce, plaintext, nil), err
}

func readErr(aead cipher.AEAD, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	_, err := io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return nil, err
	}
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce, plaintext, nil), nil
}

func counter(aead cipher.AEAD, seq uint64, plaintext []byte) []byte {
	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint64(nonce[4:], seq)
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce, plaintext, nil)
}

func copied(aead cipher.AEAD, prefix, plaintext []byte) []byte {
	nonce := make([]byte, aead.NonceSize())
	copy(nonce, prefix)
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce, plaintext, nil)
}

func open(aead cipher.AEAD, data []byte) ([]byte, error) {
	nonce, ct := data[:aead.NonceSize()], data[aead.NonceSize():]
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Open(nil, nonce, ct, nil)
}

func box(key *[32]byte, msg []byte) []byte {
	var nonce [24]byte
	io.ReadFull(rand.Reader, nonce[:])
	// ok: go-crypto-gcm-nonce-reuse
	return secretbox.Seal(nonce[:], msg, &nonce, key)
}

func param(aead cipher.AEAD, nonce, plaintext []byte) []byte {
	// ok: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce, plaintext, nil)
}

// A zero nonce is safe when the key is used for a single message (derived per
// message with fresh randomness, as some file-encryption formats do); the rule
// cannot see the key's lifetime and reports it.
func singleUseKey(fileKey, plaintext []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(fileKey)
	nonce := make([]byte, chacha20poly1305.NonceSize)
	// todook: go-crypto-gcm-nonce-reuse
	return aead.Seal(nil, nonce, plaintext, nil), nil
}
