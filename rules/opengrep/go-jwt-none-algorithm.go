//go:build ignore

// Annotated test file for go-jwt-none-algorithm. Deliberately vulnerable: do not run.
package sample

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

func issue(claims jwt.MapClaims) (string, error) {
	// ruleid: go-jwt-none-algorithm
	tok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	// ruleid: go-jwt-none-algorithm
	return tok.SignedString(jwt.UnsafeAllowNoneSignatureType)
}

func verify(raw string) (*jwt.Token, error) {
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		// ruleid: go-jwt-none-algorithm
		return jwt.UnsafeAllowNoneSignatureType, nil
	})
}

func issueHS256(claims jwt.MapClaims) (string, error) {
	// ok: go-jwt-none-algorithm
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ok: go-jwt-none-algorithm
	return tok.SignedString([]byte(os.Getenv("JWT_KEY")))
}

// ---- Adversarial cases ----

func r5KeyfuncAcceptsNone(raw string) (*jwt.Token, error) {
	// ruleid: go-jwt-none-algorithm
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return jwt.UnsafeAllowNoneSignatureType, nil })
}

func r5HS256(claims jwt.Claims, key []byte) (string, error) {
	// ok: go-jwt-none-algorithm
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
}
