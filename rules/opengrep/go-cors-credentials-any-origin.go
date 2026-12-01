//go:build ignore

// Annotated test file for go-cors-credentials-any-origin. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"

	gincors "github.com/gin-contrib/cors"
	"github.com/rs/cors"
)

func rsCors() http.Handler {
	// ruleid: go-cors-credentials-any-origin
	c := cors.New(cors.Options{
		AllowedOrigins:   []string{"*"},
		AllowCredentials: true,
	})
	return c.Handler(mux)
}

func rsCorsFunc() http.Handler {
	// ruleid: go-cors-credentials-any-origin
	c := cors.New(cors.Options{
		AllowCredentials: true,
		AllowOriginFunc:  func(origin string) bool { return true },
	})
	return c.Handler(mux)
}

func ginCors() gincors.Config {
	// ruleid: go-cors-credentials-any-origin
	return gincors.Config{
		AllowOriginFunc:  func(origin string) bool { return true },
		AllowCredentials: true,
	}
}

func manual(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-cors-credentials-any-origin
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
	w.Header().Set("Access-Control-Allow-Credentials", "true")
}

func manualVar(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	// ruleid: go-cors-credentials-any-origin
	w.Header().Set("Access-Control-Allow-Origin", origin)
}

func listed() http.Handler {
	// ok: go-cors-credentials-any-origin
	c := cors.New(cors.Options{
		AllowedOrigins:   []string{"https://app.example.com"},
		AllowCredentials: true,
	})
	return c.Handler(mux)
}

func wildcardNoCredentials() http.Handler {
	// ok: go-cors-credentials-any-origin
	c := cors.New(cors.Options{AllowedOrigins: []string{"*"}})
	return c.Handler(mux)
}

var allowed = map[string]bool{"https://app.example.com": true}

func manualChecked(w http.ResponseWriter, r *http.Request) {
	origin := r.Header.Get("Origin")
	if allowed[origin] {
		// ok: go-cors-credentials-any-origin
		w.Header().Set("Access-Control-Allow-Origin", origin)
		w.Header().Set("Access-Control-Allow-Credentials", "true")
	}
}

func manualNoCredentials(w http.ResponseWriter, r *http.Request) {
	// ok: go-cors-credentials-any-origin
	w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
}
