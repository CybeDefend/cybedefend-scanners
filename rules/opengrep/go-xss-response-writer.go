//go:build ignore

// Annotated test file for go-xss-response-writer. Deliberately vulnerable: do not run.
package sample

import (
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"io"
	"net/http"
	"strconv"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

func hello(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>Hello " + name + "</h1>"))
}

func search(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	fmt.Fprintf(w, "<p>No result for %s</p>", r.FormValue("q"))
}

func formatString(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	fmt.Fprintf(w, r.FormValue("tpl"))
}

func writeString(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	io.WriteString(w, r.Header.Get("Referer"))
}

func ginData(c *gin.Context) {
	// ruleid: go-xss-response-writer
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(c.Query("msg")))
}

func echoHTML(c echo.Context) error {
	// ruleid: go-xss-response-writer
	return c.HTML(http.StatusOK, "<div>"+c.QueryParam("m")+"</div>")
}

func escaped(w http.ResponseWriter, r *http.Request) {
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>No result for %s</p>", html.EscapeString(r.FormValue("q")))
}

func templateEscape(w http.ResponseWriter, r *http.Request) {
	// ok: go-xss-response-writer
	w.Write([]byte(template.HTMLEscapeString(r.FormValue("q"))))
}

func jsonResponse(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// ok: go-xss-response-writer
	w.Write([]byte(`{"name":"` + r.FormValue("name") + `"}`))
}

func plainText(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "echo: %s", r.FormValue("v"))
}

func nosniff(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// ok: go-xss-response-writer
	w.Write([]byte(r.FormValue("v")))
}

func marshalled(w http.ResponseWriter, r *http.Request) {
	// json.Marshal escapes <, > and & in strings.
	b, _ := json.Marshal(map[string]string{"q": r.FormValue("q")})
	// ok: go-xss-response-writer
	w.Write(b)
}

func number(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>%d items</p>", n)
}

func ginString(c *gin.Context) {
	// c.String sends text/plain.
	// ok: go-xss-response-writer
	c.String(http.StatusOK, "hello %s", c.Query("name"))
}

func ginJSONData(c *gin.Context) {
	// ok: go-xss-response-writer
	c.Data(http.StatusOK, "application/octet-stream", []byte(c.Query("blob")))
}

func constant(w http.ResponseWriter, r *http.Request) {
	// ok: go-xss-response-writer
	w.Write([]byte("<h1>Hello</h1>"))
}

func htmlTemplate(w http.ResponseWriter, r *http.Request) {
	t := template.Must(template.New("p").Parse("<p>{{.}}</p>"))
	// html/template escapes the value.
	// ok: go-xss-response-writer
	t.Execute(w, r.FormValue("q"))
}

func helperJSON(w http.ResponseWriter, r *http.Request) {
	// ok: go-xss-response-writer
	w.Write([]byte(model.MapToJSON(map[string]string{"q": r.FormValue("q")})))
}

func marshalIndent(w http.ResponseWriter, r *http.Request) {
	buf, _ := json.MarshalIndent(map[string]string{"v": r.FormValue("v")}, "", " ")
	// ok: go-xss-response-writer
	w.Write(buf)
}

func contentTypeConst(w http.ResponseWriter, r *http.Request) {
	if !started {
		w.Header().Set(xhttp.ContentType, "application/json")
	}
	// ok: go-xss-response-writer
	w.Write([]byte(r.FormValue("v")))
}

func htmlTypeSet(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// ruleid: go-xss-response-writer
	fmt.Fprint(w, "<b>"+r.FormValue("v")+"</b>")
}

func chiHello(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	fmt.Fprintf(w, "<p>%s</p>", chi.URLParam(r, "name"))
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(chi.URLParam(r, "name")))
}

// ---- Adversarial cases ----

func r5Reflect(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	// ruleid: go-xss-response-writer
	fmt.Fprintf(w, "<p>No results for %s</p>", q)
}

func r5Escaped(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query().Get("q")
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>No results for %s</p>", html.EscapeString(q))
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>No results for %s</p>", template.HTMLEscapeString(q))
}

func r5JSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// ok: go-xss-response-writer
	fmt.Fprintf(w, `{"q": %q}`, r.URL.Query().Get("q"))
}

func r5Number(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.URL.Query().Get("page"))
	// ok: go-xss-response-writer
	fmt.Fprintf(w, "<p>Page %d</p>", n)
}

func r5ErrorText(w http.ResponseWriter, r *http.Request) {
	// http.Error sends text/plain with nosniff.
	// ok: go-xss-response-writer
	http.Error(w, "unknown user "+r.URL.Query().Get("u"), http.StatusNotFound)
}

func r5Bytes(w http.ResponseWriter, r *http.Request) {
	msg := "<b>" + r.FormValue("msg") + "</b>"
	// ruleid: go-xss-response-writer
	w.Write([]byte(msg))
}

func r5Echo(c echo.Context) error {
	// ruleid: go-xss-response-writer
	return c.HTML(http.StatusOK, "<h1>"+c.QueryParam("title")+"</h1>")
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfXssResponseWriterAllowed = []string{"a", "b"}

const xfXssResponseWriterPublicHost = "www.example.com"

func xfXssResponseWriterSink(v string, w http.ResponseWriter) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

func xfXssResponseWriterHandlerA(w http.ResponseWriter, r *http.Request) {
	xfXssResponseWriterSink(r.URL.Query().Get("v"), w)
}

func xfXssResponseWriterIdent(v string) string { return v }

func xfXssResponseWriterConst(v string) string { return "fixed" }

func xfXssResponseWriterHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + xfXssResponseWriterIdent(r.URL.Query().Get("v")) + "</h1>"))
}

func xfXssResponseWriterHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-xss-response-writer
	w.Write([]byte("<h1>" + xfXssResponseWriterConst(r.URL.Query().Get("v")) + "</h1>"))
}

func xfXssResponseWriterClean(v string, w http.ResponseWriter) {
	v = html.EscapeString(v)
	// ok: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

func xfXssResponseWriterHandlerD(w http.ResponseWriter, r *http.Request) {
	xfXssResponseWriterClean(r.URL.Query().Get("v"), w)
}

type xfXssResponseWriterService struct{}

func (s *xfXssResponseWriterService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

func (s *xfXssResponseWriterService) Build(v string) string { return "x" + v }

type xfXssResponseWriterRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfXssResponseWriterImpl struct{}

func (xfXssResponseWriterImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

type xfXssResponseWriterAPI struct {
	svc    *xfXssResponseWriterService
	runner xfXssResponseWriterRunner
	store  xfXssResponseWriterStore
}

func (a *xfXssResponseWriterAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfXssResponseWriterAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfXssResponseWriterInner(v string, w http.ResponseWriter) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

func xfXssResponseWriterOuter(v string, w http.ResponseWriter) { xfXssResponseWriterInner(v, w) }

func xfXssResponseWriterHandlerF(w http.ResponseWriter, r *http.Request) {
	xfXssResponseWriterOuter(r.URL.Query().Get("v"), w)
}

func (a *xfXssResponseWriterAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-xss-response-writer
	w.Write([]byte("<h1>" + row.Name + "</h1>"))
}

func (a *xfXssResponseWriterAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + built + "</h1>"))
}

// A helper that reads the request for the handlers.
func xfXssResponseWriterParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfXssResponseWriterAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfXssResponseWriterHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + xfXssResponseWriterParam(r) + "</h1>"))
}

func (a *xfXssResponseWriterAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-xss-response-writer
	w.Write([]byte("<h1>" + v + "</h1>"))
}

// A function that returns an *http.Response works on an outgoing request.
func xfXssResponseWriterForward(r *http.Request) (*http.Response, error) {
	// ok: go-xss-response-writer
	w.Write([]byte("<h1>" + r.URL.Query().Get("v") + "</h1>"))
	return nil, nil
}

// Pass 4: the handler of a test helper kept outside a _test.go file.
func p4NewEchoServer(tb testing.TB) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ok: go-xss-response-writer
		w.Write(body)
	})
}

func p4NewEchoHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		// ruleid: go-xss-response-writer
		w.Write(body)
	})
}
