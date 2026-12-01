//go:build ignore

// Annotated test file for go-math-rand-secret. Deliberately vulnerable: do not run.
package sample

import (
	"math/rand"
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
