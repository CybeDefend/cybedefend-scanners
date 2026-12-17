//go:build ignore

// Annotated test file for go-text-template-http-response. Deliberately vulnerable: do not run.
package sample

import (
	"bytes"
	"net/http"
	"os"
	"text/template"

	"github.com/gin-gonic/gin"
)

var page = template.Must(template.New("page").Parse("<p>{{.}}</p>"))

func handler(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-text-template-http-response
	page.Execute(w, r.FormValue("q"))
}

func named(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-text-template-http-response
	page.ExecuteTemplate(w, "page", map[string]string{"user": r.FormValue("u")})
}

func ginHandler(c *gin.Context) {
	// ruleid: go-text-template-http-response
	page.Execute(c.Writer, c.Query("q"))
}

func toFile(data any) error {
	// Rendering a config file, not an HTTP response.
	// ok: go-text-template-http-response
	return page.Execute(os.Stdout, data)
}

func toBuffer(data any) string {
	var b bytes.Buffer
	// ok: go-text-template-http-response
	page.Execute(&b, data)
	return b.String()
}

func configScript(c *gin.Context) {
	// A JavaScript file with an explicit non-HTML content type, filled with server configuration.
	c.Header("Content-Type", "text/javascript; charset=utf-8")
	// ok: go-text-template-http-response
	page.Execute(c.Writer, map[string]any{"version": "1.0"})
}

func htmlPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go-text-template-http-response
	page.Execute(w, r.FormValue("q"))
}

// Pass 3: the template text is an HTML page, executed into a buffer that
// another layer writes to the response.
func p3AutoPost(action string) (string, error) {
	tmpl, err := template.New("").Parse(`
		<script>
		var form = document.createElement('form');
		form.action = "{{.ActionURL}}"
		form.submit();
		</script>`)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	// ruleid: go-text-template-http-response
	err = tmpl.Execute(&b, map[string]string{"ActionURL": action})
	return b.String(), err
}

func p3ConfigFile(name string) (string, error) {
	tmpl, err := template.New("").Parse("server_name {{.Name}};\n")
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	// ok: go-text-template-http-response
	err = tmpl.Execute(&b, map[string]string{"Name": name})
	return b.String(), err
}
