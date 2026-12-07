//go:build ignore

// Annotated test file for go-http-server-no-timeout. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"time"
)

func main1() {
	// ruleid: go-http-server-no-timeout
	http.ListenAndServe(":8080", nil)
}

func main2(h http.Handler) {
	// ruleid: go-http-server-no-timeout
	http.ListenAndServeTLS(":8443", "cert.pem", "key.pem", h)
}

func main3(h http.Handler) error {
	// ruleid: go-http-server-no-timeout
	srv := &http.Server{Addr: ":8080", Handler: h}
	return srv.ListenAndServe()
}

func good(h http.Handler) error {
	// ok: go-http-server-no-timeout
	srv := &http.Server{Addr: ":8080", Handler: h, ReadHeaderTimeout: 10 * time.Second}
	return srv.ListenAndServe()
}

func goodRead(h http.Handler) error {
	// ok: go-http-server-no-timeout
	srv := &http.Server{Addr: ":8080", Handler: h, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	return srv.ListenAndServe()
}

func setAfter(h http.Handler) error {
	// ok: go-http-server-no-timeout
	srv := &http.Server{Addr: ":8080", Handler: h}
	srv.ReadHeaderTimeout = 5 * time.Second
	return srv.ListenAndServe()
}

func methodCall(srv *http.Server) error {
	// The http.Server method, not the package function.
	// ok: go-http-server-no-timeout
	return srv.ListenAndServe()
}
