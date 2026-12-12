//go:build ignore

// Annotated test file for go-template-injection. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"net/url"
	"text/template"

	"github.com/gin-gonic/gin"
)

func preview(w http.ResponseWriter, r *http.Request) {
	body := r.FormValue("template")
	// ruleid: go-template-injection
	t, err := template.New("preview").Parse(body)
	if err == nil {
		t.Execute(w, currentUser(r))
	}
}

func preview2(w http.ResponseWriter, r *http.Request) {
	t := template.New("mail").Funcs(funcs)
	// ruleid: go-template-injection
	t.Parse("Hello " + r.URL.Query().Get("greeting"))
}

func ginPreview(c *gin.Context) {
	// ruleid: go-template-injection
	template.Must(template.New("x").Funcs(funcs).Parse(c.PostForm("tpl")))
}

func dataOnly(w http.ResponseWriter, r *http.Request) {
	t := template.Must(template.New("hello").Parse("Hello {{.}}"))
	// The template text is constant; the request value is data.
	// ok: go-template-injection
	t.Execute(w, r.FormValue("name"))
}

func urlParse(w http.ResponseWriter, r *http.Request) {
	// url.Parse, not a template.
	// ok: go-template-injection
	url.Parse(r.FormValue("next"))
}

func fromFile(text string) {
	// ok: go-template-injection
	template.New("cfg").Parse(text)
}

// ---- Adversarial cases ----

func r5UserTemplate(w http.ResponseWriter, r *http.Request) {
	src := r.FormValue("template")
	// ruleid: go-template-injection
	t, err := template.New("page").Parse(src)
	if err == nil {
		t.Execute(w, nil)
	}
}

func r5UserData(w http.ResponseWriter, r *http.Request) {
	// The request value is data for a constant template.
	// ok: go-template-injection
	t := template.Must(template.New("page").Parse("<p>{{.}}</p>"))
	t.Execute(w, r.FormValue("name"))
}

func r5Concat(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-injection
	t, _ := template.New("page").Parse("<h1>" + r.FormValue("title") + "</h1>{{.Body}}")
	t.Execute(w, nil)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfTemplateInjectionAllowed = []string{"a", "b"}

const xfTemplateInjectionPublicHost = "www.example.com"

func xfTemplateInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-template-injection
	template.New("p").Parse(v)
}

func xfTemplateInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfTemplateInjectionSink(r.URL.Query().Get("v"), w)
}

func xfTemplateInjectionIdent(v string) string { return v }

func xfTemplateInjectionConst(v string) string { return "fixed" }

func xfTemplateInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-injection
	template.New("p").Parse(xfTemplateInjectionIdent(r.URL.Query().Get("v")))
}

func xfTemplateInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-template-injection
	template.New("p").Parse(xfTemplateInjectionConst(r.URL.Query().Get("v")))
}

func xfTemplateInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfTemplateInjectionAllowed, v) {
		return
	}
	// ok: go-template-injection
	template.New("p").Parse(v)
}

func xfTemplateInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfTemplateInjectionClean(r.URL.Query().Get("v"), w)
}

type xfTemplateInjectionService struct{}

func (s *xfTemplateInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-template-injection
	template.New("p").Parse(v)
}

func (s *xfTemplateInjectionService) Build(v string) string { return "x" + v }

type xfTemplateInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfTemplateInjectionImpl struct{}

func (xfTemplateInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-template-injection
	template.New("p").Parse(v)
}

type xfTemplateInjectionAPI struct {
	svc    *xfTemplateInjectionService
	runner xfTemplateInjectionRunner
	store  xfTemplateInjectionStore
}

func (a *xfTemplateInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfTemplateInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfTemplateInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-template-injection
	template.New("p").Parse(v)
}

func xfTemplateInjectionOuter(v string, w http.ResponseWriter) { xfTemplateInjectionInner(v, w) }

func xfTemplateInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfTemplateInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfTemplateInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-template-injection
	template.New("p").Parse(row.Name)
}

func (a *xfTemplateInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-template-injection
	template.New("p").Parse(built)
}

// A helper that reads the request for the handlers.
func xfTemplateInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfTemplateInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfTemplateInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-injection
	template.New("p").Parse(xfTemplateInjectionParam(r))
}

func (a *xfTemplateInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-template-injection
	template.New("p").Parse(v)
}

// A function that returns an *http.Response works on an outgoing request.
func xfTemplateInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-template-injection
	template.New("p").Parse(r.URL.Query().Get("v"))
	return nil, nil
}
