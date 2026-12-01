//go:build ignore

// Annotated test file for go-cookie-missing-httponly. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"

	"github.com/gorilla/sessions"
)

func login(w http.ResponseWriter, token string) {
	// ruleid: go-cookie-missing-httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true})
}

func explicitFalse(w http.ResponseWriter, token string) {
	// ruleid: go-cookie-missing-httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: false})
}

func gorilla(store *sessions.CookieStore) {
	// ruleid: go-cookie-missing-httponly
	store.Options = &sessions.Options{Path: "/", MaxAge: 86400, Secure: true}
}

func good(w http.ResponseWriter, token string) {
	// ok: go-cookie-missing-httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true})
}

func setLater(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token, Secure: true}
	c.HttpOnly = true
	// ok: go-cookie-missing-httponly
	http.SetCookie(w, c)
}

func logout(w http.ResponseWriter) {
	// ok: go-cookie-missing-httponly
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", MaxAge: -1})
}

func csrfCookie(w http.ResponseWriter, token string) {
	// The page script must read the CSRF token, so HttpOnly would break it.
	// ok: go-cookie-missing-httponly
	http.SetCookie(w, &http.Cookie{Name: "XSRF-TOKEN", Value: token, Secure: true})
}

func clientRequest(r *http.Request, token string) {
	// A cookie added to an outgoing or test request, not sent to a browser.
	// ok: go-cookie-missing-httponly
	r.AddCookie(&http.Cookie{Name: "session", Value: token})
}
