//go:build ignore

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

// ---- Adversarial cases ----

func r5Webhook(w http.ResponseWriter, r *http.Request, secret string) {
	sig := r.Header.Get("X-Signature")
	mac := hmac.New(sha256.New, []byte(secret))
	expected := hex.EncodeToString(mac.Sum(nil))
	// ruleid: go-timing-unsafe-secret-comparison
	if sig != expected {
		http.Error(w, "bad signature", 401)
	}
}

func r5ConstantTime(w http.ResponseWriter, r *http.Request, secret string) {
	sig := r.Header.Get("X-Signature")
	mac := hmac.New(sha256.New, []byte(secret))
	// ok: go-timing-unsafe-secret-comparison
	if !hmac.Equal([]byte(sig), mac.Sum(nil)) {
		http.Error(w, "bad signature", 401)
	}
}

func r5EmptyCheck(token string) bool {
	// Presence tests reveal nothing about the secret's content.
	// ok: go-timing-unsafe-secret-comparison
	return token != ""
}

func r5APIKey(r *http.Request, cfg *Config) bool {
	// ruleid: go-timing-unsafe-secret-comparison
	return r.Header.Get("X-API-Key") == cfg.APIKey
}

func r5APIKeySubtle(r *http.Request, cfg *Config) bool {
	// ok: go-timing-unsafe-secret-comparison
	return subtle.ConstantTimeCompare([]byte(r.Header.Get("X-API-Key")), []byte(cfg.APIKey)) == 1
}

func r5TokenType(tokenType string) bool {
	// A token kind, not a secret value.
	// ok: go-timing-unsafe-secret-comparison
	return tokenType == "Bearer"
}

// Known limits seen on real code: the word that names a secret is the object, not the compared value.
func r5ObjectNamedSecret(secret *corev1.Secret) bool {
	// todook: go-timing-unsafe-secret-comparison
	return secret.Annotations[managedByKey] == managedByValue
}

func r5MaskedDestination(mfa *MfaProps, dest string) bool {
	// A masked e-mail address shown to the user is compared, not the secret.
	// todook: go-timing-unsafe-secret-comparison
	return maskEmail(mfa.Secret) == dest
}
