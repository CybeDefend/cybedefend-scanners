//go:build ignore

// Annotated test file for go-jwt-parse-unverified. Deliberately vulnerable: do not run.
package sample

import (
	"github.com/go-jose/go-jose/v4/jwt"
	jwtv5 "github.com/golang-jwt/jwt/v5"
	jwx "github.com/lestrrat-go/jwx/v2/jwt"
)

func userFromToken(raw string) string {
	claims := jwtv5.MapClaims{}
	// ruleid: go-jwt-parse-unverified
	jwtv5.NewParser().ParseUnverified(raw, claims)
	return claims["sub"].(string)
}

func userFromTokenParser(p *jwtv5.Parser, raw string) {
	claims := &jwtv5.RegisteredClaims{}
	// ruleid: go-jwt-parse-unverified
	_, _, _ = p.ParseUnverified(raw, claims)
}

func joseClaims(tok *jwt.JSONWebToken) {
	var c jwt.Claims
	// ruleid: go-jwt-parse-unverified
	tok.UnsafeClaimsWithoutVerification(&c)
}

func verified(raw string, key []byte) {
	// ok: go-jwt-parse-unverified
	jwtv5.Parse(raw, func(t *jwtv5.Token) (interface{}, error) { return key, nil }, jwtv5.WithValidMethods([]string{"HS256"}))
}

func joseVerified(tok *jwt.JSONWebToken, key []byte) {
	var c jwt.Claims
	// ok: go-jwt-parse-unverified
	tok.Claims(key, &c)
}

func jwxInsecure(raw []byte) {
	// ruleid: go-jwt-parse-unverified
	tok, _ := jwx.ParseInsecure(raw)
	// ruleid: go-jwt-parse-unverified
	tok2, _ := jwx.Parse(raw, jwx.WithVerify(false))
	_, _ = tok, tok2
}

func jwxVerified(raw []byte, keys jwk.Set) {
	// ok: go-jwt-parse-unverified
	tok, _ := jwx.Parse(raw, jwx.WithKeySet(keys))
	_ = tok
}

// ---- Adversarial cases ----

func r5ParserStruct(raw string) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	p := jwt.NewParser()
	// ruleid: go-jwt-parse-unverified
	_, _, err := p.ParseUnverified(raw, claims)
	return claims, err
}

func r5Verified(raw string, key []byte) (*jwt.Token, error) {
	// ok: go-jwt-parse-unverified
	return jwt.Parse(raw, func(t *jwt.Token) (interface{}, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}))
}
