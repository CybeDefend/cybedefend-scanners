//go:build ignore

// Annotated test file for go-template-trusted-type-tainted. Deliberately vulnerable: do not run.
package sample

import (
	"html"
	"html/template"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/microcosm-cc/bluemonday"
)

type page struct {
	Bio  template.HTML
	Link template.URL
}

func profile(w http.ResponseWriter, r *http.Request) {
	bio := r.FormValue("bio")
	// ruleid: go-template-trusted-type-tainted
	p := page{Bio: template.HTML(bio)}
	tmpl.Execute(w, p)
}

func link(c *gin.Context) {
	// ruleid: go-template-trusted-type-tainted
	c.HTML(http.StatusOK, "page.tmpl", gin.H{"href": template.URL(c.Query("next"))})
}

func script(w http.ResponseWriter, r *http.Request) {
	cfg := "var user = '" + r.URL.Query().Get("u") + "';"
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, map[string]any{"js": template.JS(cfg)})
}

func attr(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTMLAttr(`title="`+r.Header.Get("X-Title")+`"`))
}

func plain(w http.ResponseWriter, r *http.Request) {
	// Passed as a string, html/template escapes it.
	// ok: go-template-trusted-type-tainted
	tmpl.Execute(w, page{Bio: "x"}, r.FormValue("bio"))
}

func sanitized(w http.ResponseWriter, r *http.Request) {
	policy := bluemonday.UGCPolicy()
	// ok: go-template-trusted-type-tainted
	_ = template.HTML(policy.Sanitize(r.FormValue("bio")))
}

func escaped(w http.ResponseWriter, r *http.Request) {
	// ok: go-template-trusted-type-tainted
	_ = template.HTML("<b>" + html.EscapeString(r.FormValue("name")) + "</b>")
}

func constant() template.HTML {
	// ok: go-template-trusted-type-tainted
	return template.HTML("<br>")
}

func fromDatabase(md string) template.HTML {
	// Not request data in this function.
	// ok: go-template-trusted-type-tainted
	return template.HTML(md)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfTemplateTrustedTypeTaintedAllowed = []string{"a", "b"}

const xfTemplateTrustedTypeTaintedPublicHost = "www.example.com"

func xfTemplateTrustedTypeTaintedSink(v string, w http.ResponseWriter) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

func xfTemplateTrustedTypeTaintedHandlerA(w http.ResponseWriter, r *http.Request) {
	xfTemplateTrustedTypeTaintedSink(r.URL.Query().Get("v"), w)
}

func xfTemplateTrustedTypeTaintedIdent(v string) string { return v }

func xfTemplateTrustedTypeTaintedConst(v string) string { return "fixed" }

func xfTemplateTrustedTypeTaintedHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(xfTemplateTrustedTypeTaintedIdent(r.URL.Query().Get("v"))))
}

func xfTemplateTrustedTypeTaintedHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(xfTemplateTrustedTypeTaintedConst(r.URL.Query().Get("v"))))
}

func xfTemplateTrustedTypeTaintedClean(v string, w http.ResponseWriter) {
	v = html.EscapeString(v)
	// ok: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

func xfTemplateTrustedTypeTaintedHandlerD(w http.ResponseWriter, r *http.Request) {
	xfTemplateTrustedTypeTaintedClean(r.URL.Query().Get("v"), w)
}

type xfTemplateTrustedTypeTaintedService struct{}

func (s *xfTemplateTrustedTypeTaintedService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

func (s *xfTemplateTrustedTypeTaintedService) Build(v string) string { return "x" + v }

type xfTemplateTrustedTypeTaintedRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfTemplateTrustedTypeTaintedImpl struct{}

func (xfTemplateTrustedTypeTaintedImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

type xfTemplateTrustedTypeTaintedAPI struct {
	svc    *xfTemplateTrustedTypeTaintedService
	runner xfTemplateTrustedTypeTaintedRunner
	store  xfTemplateTrustedTypeTaintedStore
}

func (a *xfTemplateTrustedTypeTaintedAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfTemplateTrustedTypeTaintedAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfTemplateTrustedTypeTaintedInner(v string, w http.ResponseWriter) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

func xfTemplateTrustedTypeTaintedOuter(v string, w http.ResponseWriter) {
	xfTemplateTrustedTypeTaintedInner(v, w)
}

func xfTemplateTrustedTypeTaintedHandlerF(w http.ResponseWriter, r *http.Request) {
	xfTemplateTrustedTypeTaintedOuter(r.URL.Query().Get("v"), w)
}

func (a *xfTemplateTrustedTypeTaintedAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(row.Name))
}

func (a *xfTemplateTrustedTypeTaintedAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(built))
}

// A helper that reads the request for the handlers.
func xfTemplateTrustedTypeTaintedParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfTemplateTrustedTypeTaintedAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfTemplateTrustedTypeTaintedHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(xfTemplateTrustedTypeTaintedParam(r)))
}

func (a *xfTemplateTrustedTypeTaintedAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(v))
}

// A function that returns an *http.Response works on an outgoing request.
func xfTemplateTrustedTypeTaintedForward(r *http.Request) (*http.Response, error) {
	// ok: go-template-trusted-type-tainted
	tmpl.Execute(w, template.HTML(r.URL.Query().Get("v")))
	return nil, nil
}
