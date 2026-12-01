//go:build ignore

// Annotated test file for go-cookie-missing-secure. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"time"

	"github.com/gorilla/sessions"
)

func login(w http.ResponseWriter, token string) {
	// ruleid: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, HttpOnly: true, Path: "/"})
}

func explicitFalse(w http.ResponseWriter, token string) {
	// ruleid: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: false, HttpOnly: true})
}

func gorilla(store *sessions.CookieStore) {
	// ruleid: go-cookie-missing-secure
	store.Options = &sessions.Options{Path: "/", MaxAge: 86400, HttpOnly: true}
}

func good(w http.ResponseWriter, token string) {
	// ok: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func configured(w http.ResponseWriter, token string, secure bool) {
	// ok: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: token, Secure: secure, HttpOnly: true})
}

func setLater(w http.ResponseWriter, token string) {
	c := &http.Cookie{Name: "session", Value: token}
	c.Secure = true
	c.HttpOnly = true
	// ok: go-cookie-missing-secure
	http.SetCookie(w, c)
}

func logout(w http.ResponseWriter) {
	// Deleting a cookie: no value is exposed.
	// ok: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", MaxAge: -1})
	// ok: go-cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: "remember", Value: "", Expires: time.Unix(0, 0)})
}

func clientRequest(r *http.Request, token string) {
	// A cookie added to an outgoing or test request, not sent to a browser.
	// ok: go-cookie-missing-secure
	r.AddCookie(&http.Cookie{Name: "session", Value: token})
}
