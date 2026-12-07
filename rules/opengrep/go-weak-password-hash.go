//go:build ignore

// Annotated test file for go-weak-password-hash. Deliberately vulnerable: do not run.
package sample

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"io"

	"golang.org/x/crypto/bcrypt"
)

func hashPassword(password string) string {
	// ruleid: go-weak-password-hash
	sum := md5.Sum([]byte(password))
	return hex.EncodeToString(sum[:])
}

func hashUser(u User) [20]byte {
	// ruleid: go-weak-password-hash
	return sha1.Sum([]byte(u.Password))
}

func hashPwd(pwd []byte) [32]byte {
	// ruleid: go-weak-password-hash
	return sha256.Sum256(pwd)
}

func streamed(salt, passwd string) []byte {
	h := sha256.New()
	io.WriteString(h, salt)
	// ruleid: go-weak-password-hash
	io.WriteString(h, passwd)
	return h.Sum(nil)
}

func good(password string) ([]byte, error) {
	// ok: go-weak-password-hash
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func etag(body []byte) [16]byte {
	// A content checksum, not a password.
	// ok: go-weak-password-hash
	return md5.Sum(body)
}

func fingerprint(key []byte) [32]byte {
	// ok: go-weak-password-hash
	return sha256.Sum256(key)
}

func passwordResetTokenHash(token string) [32]byte {
	// Hashing a random token for lookup is fine; the argument is not a password.
	// ok: go-weak-password-hash
	return sha256.Sum256([]byte(token))
}

// ---- Adversarial cases ----

func r5SaltedSHA(password, salt string) string {
	// ruleid: go-weak-password-hash
	sum := sha256.Sum256([]byte(salt + password))
	return hex.EncodeToString(sum[:])
}

func r5Bcrypt(password string) ([]byte, error) {
	// ok: go-weak-password-hash
	return bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
}

func r5FileDigest(data []byte) string {
	// A checksum of file content, not a credential.
	// ok: go-weak-password-hash
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
