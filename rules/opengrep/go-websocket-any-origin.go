//go:build ignore

// Annotated test file for go-websocket-any-origin. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"

	"github.com/gorilla/websocket"
)

// ruleid: go-websocket-any-origin
var upgrader = websocket.Upgrader{
	ReadBufferSize: 1024,
	CheckOrigin:    func(r *http.Request) bool { return true },
}

func setup(u *websocket.Upgrader) {
	// ruleid: go-websocket-any-origin
	u.CheckOrigin = func(r *http.Request) bool { return true }
}

// ok: go-websocket-any-origin
var safeUpgrader = websocket.Upgrader{ReadBufferSize: 1024}

// ok: go-websocket-any-origin
var checked = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "https://app.example.com" },
}
