//go:build ignore

// Annotated test file for go-weak-cipher. Deliberately vulnerable: do not run.
package sample

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/rc4"
)

func encryptDES(key []byte) {
	// ruleid: go-weak-cipher
	block, _ := des.NewCipher(key)
	_ = block
}

func encrypt3DES(key []byte) {
	// ruleid: go-weak-cipher
	block, _ := des.NewTripleDESCipher(key)
	_ = block
}

func encryptRC4(key []byte) {
	// ruleid: go-weak-cipher
	c, _ := rc4.NewCipher(key)
	_ = c
}

func encryptAES(key []byte) {
	// ok: go-weak-cipher
	block, _ := aes.NewCipher(key)
	// ok: go-weak-cipher
	gcm, _ := cipher.NewGCM(block)
	_ = gcm
}
