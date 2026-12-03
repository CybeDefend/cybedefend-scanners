//go:build ignore

// Annotated test file for go-math-rand-secret. Deliberately vulnerable: do not run.
package sample

import (
	"math/rand"
	mrand "math/rand"
	"time"
)

const letters = "abcdefghijklmnopqrstuvwxyz0123456789"

func GenerateToken(n int) string {
	b := make([]byte, n)
	for i := range b {
		// ruleid: go-math-rand-secret
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}

func (s *Service) newSessionID() int64 {
	// ruleid: go-math-rand-secret
	return rand.Int63()
}

func randomPassword() string {
	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	b := make([]byte, 12)
	for i := range b {
		// ruleid: go-math-rand-secret
		b[i] = letters[rng.Intn(len(letters))]
	}
	return string(b)
}

func makeSalt() []byte {
	b := make([]byte, 16)
	// ruleid: go-math-rand-secret
	rand.Read(b)
	return b
}

func jitter() time.Duration {
	// Backoff jitter does not need to be unpredictable.
	// ok: go-math-rand-secret
	return time.Duration(rand.Intn(100)) * time.Millisecond
}

func shuffleTokens(tokens []string) {
	// The function name mentions tokens, but the shuffle only orders a list.
	// todook: go-math-rand-secret
	rand.Shuffle(len(tokens), func(i, j int) { tokens[i], tokens[j] = tokens[j], tokens[i] })
}

// ---- Adversarial cases ----

func r5ResetToken() string {
	b := make([]byte, 16)
	for i := range b {
		// ruleid: go-math-rand-secret
		b[i] = letters[mrand.Intn(len(letters))]
	}
	token := string(b)
	return token
}

func r5Jitter() time.Duration {
	// Back-off jitter is not a secret.
	// ok: go-math-rand-secret
	return time.Duration(mrand.Intn(1000)) * time.Millisecond
}

func r5CryptoToken() string {
	b := make([]byte, 16)
	// ok: go-math-rand-secret
	crand.Read(b)
	token := hex.EncodeToString(b)
	return token
}
