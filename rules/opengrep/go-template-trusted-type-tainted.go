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
