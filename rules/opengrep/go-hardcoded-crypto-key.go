// Annotated test file for go-hardcoded-crypto-key. Deliberately vulnerable: do not run.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"os"

	"golang.org/x/crypto/chacha20poly1305"
)

const signingKey = "this-is-the-hmac-signing-key"

var aesKey = []byte("0123456789abcdef0123456789abcdef")

func literal() (cipher.Block, error) {
	// ruleid: go-hardcoded-crypto-key
	return aes.NewCipher([]byte("0123456789abcdef"))
}

func constant(msg []byte) []byte {
	// A fixed HMAC key is often a domain-separation label, not a secret: not reported.
	// ok: go-hardcoded-crypto-key
	m := hmac.New(sha256.New, []byte(signingKey))
	m.Write(msg)
	return m.Sum(nil)
}

const cipherKey = "0123456789abcdef"

func constKey() (cipher.Block, error) {
	// ruleid: go-hardcoded-crypto-key
	return aes.NewCipher([]byte(cipherKey))
}

func pkgVar() (cipher.Block, error) {
	// ruleid: go-hardcoded-crypto-key
	return aes.NewCipher(aesKey)
}

func bytesLiteral() (cipher.AEAD, error) {
	// ruleid: go-hardcoded-crypto-key
	return chacha20poly1305.New([]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32})
}

func zeros() (cipher.Block, error) {
	// ruleid: go-hardcoded-crypto-key
	return aes.NewCipher(make([]byte, 32))
}

func fromEnv() (cipher.Block, error) {
	// ok: go-hardcoded-crypto-key
	return aes.NewCipher([]byte(os.Getenv("APP_KEY")))
}

func random() (cipher.Block, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	// ok: go-hardcoded-crypto-key
	return aes.NewCipher(key)
}

func param(secret []byte, msg []byte) []byte {
	// ok: go-hardcoded-crypto-key
	m := hmac.New(sha256.New, secret)
	m.Write(msg)
	return m.Sum(nil)
}
