//go:build ignore

// Annotated test file for go-jwt-hardcoded-key. Deliberately vulnerable: do not run.
package sample

import (
	"os"

	"github.com/golang-jwt/jwt/v5"
)

var signingKey = []byte(os.Getenv("JWT_SIGNING_KEY"))

func issue(claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ruleid: go-jwt-hardcoded-key
	return tok.SignedString([]byte("super-secret-key"))
}

func verify(raw string) (*jwt.Token, error) {
	// ruleid: go-jwt-hardcoded-key
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return []byte("super-secret-key"), nil
	})
}

func verifyClaims(raw string, c *jwt.RegisteredClaims) (*jwt.Token, error) {
	// ruleid: go-jwt-hardcoded-key
	return jwt.ParseWithClaims(raw, c, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, jwt.ErrSignatureInvalid
		}
		return []byte("changeme"), nil
	})
}

func issueFromEnv(claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	// ok: go-jwt-hardcoded-key
	return tok.SignedString(signingKey)
}

func verifyFromEnv(raw string) (*jwt.Token, error) {
	// ok: go-jwt-hardcoded-key
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) {
		return signingKey, nil
	})
}

func rsaKey(claims jwt.MapClaims) (string, error) {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	// ok: go-jwt-hardcoded-key
	return tok.SignedString(privateKey)
}

// ---- Adversarial cases ----

const r5Secret = "s3cr3t-signing-key"

func r5ConstKey(claims jwt.Claims) (string, error) {
	// ruleid: go-jwt-hardcoded-key
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("change-me"))
}

func r5EnvKey(claims jwt.Claims) (string, error) {
	// ok: go-jwt-hardcoded-key
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte(os.Getenv("JWT_SECRET")))
}

func r5ConfigKey(claims jwt.Claims, cfg *Config) (string, error) {
	// ok: go-jwt-hardcoded-key
	return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(cfg.SigningKey)
}

func r5KeyfuncLiteral(raw string) (*jwt.Token, error) {
	// ruleid: go-jwt-hardcoded-key
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return []byte("change-me"), nil })
}
