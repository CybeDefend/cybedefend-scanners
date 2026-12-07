//go:build ignore

// Annotated test file for go-weak-rsa-key. Deliberately vulnerable: do not run.
package sample

import (
	"crypto/rand"
	"crypto/rsa"
)

const keyBits = 4096

func weak() (*rsa.PrivateKey, error) {
	// ruleid: go-weak-rsa-key
	return rsa.GenerateKey(rand.Reader, 1024)
}

func weakest() (*rsa.PrivateKey, error) {
	// ruleid: go-weak-rsa-key
	return rsa.GenerateKey(rand.Reader, 512)
}

func ok2048() (*rsa.PrivateKey, error) {
	// ok: go-weak-rsa-key
	return rsa.GenerateKey(rand.Reader, 2048)
}

func okConst() (*rsa.PrivateKey, error) {
	// ok: go-weak-rsa-key
	return rsa.GenerateKey(rand.Reader, keyBits)
}

func fromConfig(bits int) (*rsa.PrivateKey, error) {
	// ok: go-weak-rsa-key
	return rsa.GenerateKey(rand.Reader, bits)
}
