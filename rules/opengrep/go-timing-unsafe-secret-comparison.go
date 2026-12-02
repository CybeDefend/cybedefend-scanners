// Annotated test file for go-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
package webhooks

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
)

func github(w http.ResponseWriter, r *http.Request, body []byte, secret []byte) {
	sig := r.Header.Get("X-Hub-Signature-256")
	h := hmac.New(sha256.New, secret)
	h.Write(body)
	expected := "sha256=" + hex.EncodeToString(h.Sum(nil))
	// ruleid: go-timing-unsafe-secret-comparison
	if sig != expected {
		w.WriteHeader(http.StatusUnauthorized)
	}
}

func rawBytes(expectedMAC, messageMAC []byte) bool {
	// ruleid: go-timing-unsafe-secret-comparison
	return bytes.Equal(messageMAC, expectedMAC)
}

func apiKey(r *http.Request, cfg *Config) bool {
	// ruleid: go-timing-unsafe-secret-comparison
	return r.Header.Get("X-Api-Key") == cfg.APIKey
}

func reset(user *User, token string) bool {
	// ruleid: go-timing-unsafe-secret-comparison
	return user.ResetToken == token
}

func bearer(r *http.Request, cfg *Config) bool {
	token := r.URL.Query().Get("access_token")
	// ruleid: go-timing-unsafe-secret-comparison
	return token == cfg.AccessToken
}

// --- safe shapes ---

func safe(sig string, expectedMAC []byte, apiKey, provided string) bool {
	// ok: go-timing-unsafe-secret-comparison
	if !hmac.Equal([]byte(sig), expectedMAC) {
		return false
	}
	// ok: go-timing-unsafe-secret-comparison
	return subtle.ConstantTimeCompare([]byte(apiKey), []byte(provided)) == 1
}

func metadata(token, tokenType, apiKey string, signature []byte) bool {
	// ok: go-timing-unsafe-secret-comparison
	if token == "" {
		return false
	}
	// ok: go-timing-unsafe-secret-comparison
	if tokenType == "Bearer" {
		return true
	}
	// ok: go-timing-unsafe-secret-comparison
	if signature == nil {
		return false
	}
	// ok: go-timing-unsafe-secret-comparison
	return len(apiKey) == 32
}

func enums(caller *Caller, key string) bool {
	// ok: go-timing-unsafe-secret-comparison
	if caller.CallSecrets == jobparser.SecretsInherit {
		return true
	}
	// ok: go-timing-unsafe-secret-comparison
	return key == "internal.secret_key"
}

func checksum(digest, expectedDigest []byte) bool {
	// ok: go-timing-unsafe-secret-comparison
	return bytes.Equal(digest, expectedDigest)
}

func zipMagic(signature uint32) bool {
	// ok: go-timing-unsafe-secret-comparison
	return signature == fileHeaderSignature
}

func changed(oldToken, accessToken string) bool {
	// ok: go-timing-unsafe-secret-comparison
	return accessToken != oldToken
}
