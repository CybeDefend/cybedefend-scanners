//go:build ignore

// Annotated test file for go-pprof-exposed. Deliberately vulnerable: do not run.
package sample

// ruleid: go-pprof-exposed
import _ "net/http/pprof"

// ok: go-pprof-exposed
import "runtime/pprof"

// ok: go-pprof-exposed
import httppprof "net/http/pprof"

func adminMux() {
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", httppprof.Index)
	go http.ListenAndServe("127.0.0.1:6060", mux)
	_ = pprof.StartCPUProfile
}
