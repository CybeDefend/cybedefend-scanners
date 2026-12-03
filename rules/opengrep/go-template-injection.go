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
