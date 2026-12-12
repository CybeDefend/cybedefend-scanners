//go:build ignore

// Annotated test file for go-code-injection. Deliberately vulnerable: do not run.
package sample

import (
	"encoding/json"
	"net/http"

	"github.com/dop251/goja"
	"github.com/gin-gonic/gin"
	"github.com/robertkrimen/otto"
	"github.com/traefik/yaegi/interp"
)

func gojaEval(w http.ResponseWriter, r *http.Request) {
	vm := goja.New()
	// ruleid: go-code-injection
	v, _ := vm.RunString(r.FormValue("expr"))
	_ = v
}

func gojaConcat(c *gin.Context) {
	vm := goja.New()
	src := "function f(x) { return " + c.Query("formula") + " }"
	// ruleid: go-code-injection
	prg, _ := goja.Compile("formula.js", src, true)
	vm.RunProgram(prg)
}

func gojaBody(w http.ResponseWriter, r *http.Request) {
	var in struct{ Script string }
	json.NewDecoder(r.Body).Decode(&in)
	vm := goja.New()
	// ruleid: go-code-injection
	vm.RunScript("user.js", in.Script)
}

func gojaAsData(w http.ResponseWriter, r *http.Request) {
	vm := goja.New()
	vm.Set("input", r.FormValue("expr"))
	// ok: go-code-injection
	vm.RunString("input.toUpperCase()")
}

func gojaQuoted(w http.ResponseWriter, r *http.Request) {
	vm := goja.New()
	b, _ := json.Marshal(r.FormValue("name"))
	// ok: go-code-injection
	vm.RunString("greet(" + string(b) + ")")
}

func ottoRun(c *gin.Context) {
	vm := otto.New()
	// ruleid: go-code-injection
	vm.Run(c.PostForm("code"))
	// ruleid: go-code-injection
	vm.Eval("var x = " + c.Query("x"))
	// ok: go-code-injection
	vm.Run(`console.log("ready")`)
}

func yaegiEval(w http.ResponseWriter, r *http.Request) {
	i := interp.New(interp.Options{})
	// ruleid: go-code-injection
	i.Eval(r.URL.Query().Get("src"))
}

func pluginScript(script string) {
	vm := goja.New()
	// A script from the server's own plugin directory, not from the request.
	// ok: go-code-injection
	vm.RunString(script)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfCodeInjectionAllowed = []string{"a", "b"}

const xfCodeInjectionPublicHost = "www.example.com"

func xfCodeInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-code-injection
	goja.New().RunString(v)
}

func xfCodeInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfCodeInjectionSink(r.URL.Query().Get("v"), w)
}

func xfCodeInjectionIdent(v string) string { return v }

func xfCodeInjectionConst(v string) string { return "fixed" }

func xfCodeInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-code-injection
	goja.New().RunString(xfCodeInjectionIdent(r.URL.Query().Get("v")))
}

func xfCodeInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-code-injection
	goja.New().RunString(xfCodeInjectionConst(r.URL.Query().Get("v")))
}

func xfCodeInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfCodeInjectionAllowed, v) {
		return
	}
	// ok: go-code-injection
	goja.New().RunString(v)
}

func xfCodeInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfCodeInjectionClean(r.URL.Query().Get("v"), w)
}

type xfCodeInjectionService struct{}

func (s *xfCodeInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-code-injection
	goja.New().RunString(v)
}

func (s *xfCodeInjectionService) Build(v string) string { return "x" + v }

type xfCodeInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfCodeInjectionImpl struct{}

func (xfCodeInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-code-injection
	goja.New().RunString(v)
}

type xfCodeInjectionAPI struct {
	svc    *xfCodeInjectionService
	runner xfCodeInjectionRunner
	store  xfCodeInjectionStore
}

func (a *xfCodeInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfCodeInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfCodeInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-code-injection
	goja.New().RunString(v)
}

func xfCodeInjectionOuter(v string, w http.ResponseWriter) { xfCodeInjectionInner(v, w) }

func xfCodeInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfCodeInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfCodeInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-code-injection
	goja.New().RunString(row.Name)
}

func (a *xfCodeInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-code-injection
	goja.New().RunString(built)
}

// A helper that reads the request for the handlers.
func xfCodeInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfCodeInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfCodeInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-code-injection
	goja.New().RunString(xfCodeInjectionParam(r))
}

func (a *xfCodeInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-code-injection
	goja.New().RunString(v)
}

// A function that returns an *http.Response works on an outgoing request.
func xfCodeInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-code-injection
	goja.New().RunString(r.URL.Query().Get("v"))
	return nil, nil
}
