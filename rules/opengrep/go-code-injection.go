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
