//go:build ignore

// Annotated test file for go-ssrf. Deliberately vulnerable: do not run.
package sample

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
)

var apiBaseURL = "https://api.internal.example"

func proxy(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: go-ssrf
	resp, err := http.Get(target)
	if err == nil {
		resp.Body.Close()
	}
}

func webhookTest(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ssrf
	req, _ := http.NewRequestWithContext(r.Context(), "POST", r.FormValue("hook"), nil)
	http.DefaultClient.Do(req)
}

func hostOnly(w http.ResponseWriter, r *http.Request) {
	host := r.Header.Get("X-Backend")
	// ruleid: go-ssrf
	http.Get("http://" + host + "/status")
}

func formatted(c *gin.Context) {
	client := &http.Client{}
	// ruleid: go-ssrf
	client.Get(fmt.Sprintf("https://%s/api/v1/info", c.Query("domain")))
}

func dial(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ssrf
	net.Dial("tcp", r.FormValue("addr"))
}

func parsed(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("feed"))
	// ruleid: go-ssrf
	http.Get(u.String())
}

func fixedHostPath(w http.ResponseWriter, r *http.Request) {
	// The host is fixed; the request value only lands in the path, escaped.
	// ok: go-ssrf
	http.Get("https://api.github.com/users/" + url.PathEscape(r.FormValue("user")))
}

func fixedHostLiteral(c *gin.Context) {
	// ok: go-ssrf
	http.Get("https://api.example.com/v1/items/" + c.Param("id"))
}

func fixedHostFormat(c *gin.Context) {
	// ok: go-ssrf
	http.NewRequest("GET", fmt.Sprintf("https://api.example.com/repos/%s/%s", c.Param("owner"), c.Param("repo")), nil)
}

func configuredBase(c *gin.Context) {
	// The scheme and host come from configuration.
	// ok: go-ssrf
	http.Get(apiBaseURL + "/orders/" + c.Param("id"))
}

func escapedQuery(w http.ResponseWriter, r *http.Request) {
	// ok: go-ssrf
	http.Get("https://search.example.com/?q=" + url.QueryEscape(r.FormValue("q")))
}

func numericID(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.FormValue("id"))
	// ok: go-ssrf
	http.Get(fmt.Sprint("https://api.example.com/items/", id))
}

func fromConfig(endpoint string) {
	// ok: go-ssrf
	http.Get(endpoint)
}

func bodyNotURL(w http.ResponseWriter, r *http.Request) {
	// The request body is the payload, not the destination.
	// ok: go-ssrf
	http.Post("https://hooks.example.com/ingest", "application/json", r.Body)
}

func followLogin(ctx context.Context, client *http.Client, form url.Values) error {
	resp, err := client.Get("https://idp.example.com/login")
	if err != nil {
		return err
	}
	lastReq := resp.Request
	// lastReq is the client's own request after redirects, not a request this server received.
	// ok: go-ssrf
	_, err = http.NewRequestWithContext(ctx, http.MethodPost, lastReq.URL.String(), strings.NewReader(form.Encode()))
	return err
}

type Transport struct{ base http.RoundTripper }

// In a RoundTripper the request is the outgoing client request, not one this server received.
func (t *Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	// ok: go-ssrf
	r, err := http.NewRequest(request.Method, request.URL.String(), request.Body)
	if err != nil {
		return nil, err
	}
	return t.base.RoundTrip(r)
}

func fiberFetch(c *fiber.Ctx) error {
	// ruleid: go-ssrf
	resp, err := http.Get(c.Query("url"))
	_ = resp
	return err
}

func chiFetch(w http.ResponseWriter, r *http.Request) {
	host := chi.URLParam(r, "host")
	// ruleid: go-ssrf
	http.Get("http://" + host + "/status")
	// ok: go-ssrf
	http.Get("https://status.example.com/" + url.PathEscape(host))
}

func echoFetch(c echo.Context) error {
	var in struct{ Webhook string }
	c.Bind(&in)
	// ruleid: go-ssrf
	_, err := http.Post(in.Webhook, "application/json", nil)
	return err
}

// ---- Adversarial cases ----

func r5ClientDo(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("url")
	// ruleid: go-ssrf
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, target, nil)
	http.DefaultClient.Do(req)
}

func r5FieldClient(s *Server, w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ssrf
	s.httpClient.Get(r.FormValue("webhook"))
}

func r5HostConcat(w http.ResponseWriter, r *http.Request) {
	// The request chooses the host.
	// ruleid: go-ssrf
	http.Get("http://" + r.FormValue("host") + "/status")
	// ruleid: go-ssrf
	http.Get(fmt.Sprintf("https://%s/api/v1/ping", r.FormValue("host")))
}

func r5Resty(c *gin.Context) {
	// ruleid: go-ssrf
	resty.New().R().Get(c.Query("url"))
}

func r5Parsed(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil {
		return
	}
	// Parsing alone validates nothing.
	// ruleid: go-ssrf
	http.Get(u.String())
}

func r5HostAllow(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("url"))
	if err != nil || !allowedHosts[u.Hostname()] {
		http.Error(w, "forbidden", 403)
		return
	}
	// ok: go-ssrf
	http.Get(u.String())
}

func r5HostAllow2(w http.ResponseWriter, r *http.Request) {
	u, _ := url.Parse(r.FormValue("url"))
	if u.Host != "api.example.com" {
		return
	}
	// ok: go-ssrf
	http.Get(u.String())
}

func r5PathOnly(w http.ResponseWriter, r *http.Request) {
	// Only the path and a query value come from the request; the host is fixed.
	// ok: go-ssrf
	http.Get("https://api.example.com/users/" + url.PathEscape(r.FormValue("id")))
	// ok: go-ssrf
	http.Get(upstreamBase + "/v1/items?q=" + url.QueryEscape(r.FormValue("q")))
	// ok: go-ssrf
	http.Get(fmt.Sprintf("https://api.example.com/v1/items/%s", r.FormValue("id")))
}

func r5Proxy(w http.ResponseWriter, r *http.Request) {
	// A reverse proxy to a configured upstream that keeps the incoming path.
	// ok: go-ssrf
	req, _ := http.NewRequest(r.Method, cfg.Upstream+r.URL.Path, r.Body)
	http.DefaultClient.Do(req)
}

func r5HTTPCache(s *Server, w http.ResponseWriter, r *http.Request) {
	// A lookup in a response cache keyed by the request URL, not an outgoing request.
	// ok: go-ssrf
	entry := s.httpCache.Get(r.URL.String())
	_ = entry
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfSsrfAllowed = []string{"a", "b"}

const xfSsrfPublicHost = "www.example.com"

func xfSsrfSink(v string, w http.ResponseWriter) {
	// ruleid: go-ssrf
	http.Get(v)
}

func xfSsrfHandlerA(w http.ResponseWriter, r *http.Request) {
	xfSsrfSink(r.URL.Query().Get("v"), w)
}

func xfSsrfIdent(v string) string { return v }

func xfSsrfConst(v string) string { return "fixed" }

func xfSsrfHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ssrf
	http.Get(xfSsrfIdent(r.URL.Query().Get("v")))
}

func xfSsrfHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-ssrf
	http.Get(xfSsrfConst(r.URL.Query().Get("v")))
}

func xfSsrfClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfSsrfAllowed, v) {
		return
	}
	// ok: go-ssrf
	http.Get(v)
}

func xfSsrfHandlerD(w http.ResponseWriter, r *http.Request) {
	xfSsrfClean(r.URL.Query().Get("v"), w)
}

type xfSsrfService struct{}

func (s *xfSsrfService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-ssrf
	http.Get(v)
}

func (s *xfSsrfService) Build(v string) string { return "x" + v }

type xfSsrfRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfSsrfImpl struct{}

func (xfSsrfImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-ssrf
	http.Get(v)
}

type xfSsrfAPI struct {
	svc    *xfSsrfService
	runner xfSsrfRunner
	store  xfSsrfStore
}

func (a *xfSsrfAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfSsrfAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfSsrfInner(v string, w http.ResponseWriter) {
	// ruleid: go-ssrf
	http.Get(v)
}

func xfSsrfOuter(v string, w http.ResponseWriter) { xfSsrfInner(v, w) }

func xfSsrfHandlerF(w http.ResponseWriter, r *http.Request) {
	xfSsrfOuter(r.URL.Query().Get("v"), w)
}

func (a *xfSsrfAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-ssrf
	http.Get(row.Name)
}

func (a *xfSsrfAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-ssrf
	http.Get(built)
}

// A helper that reads the request for the handlers.
func xfSsrfParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfSsrfAPI) param(r *http.Request) (string, error) { return r.URL.Query().Get("v"), nil }

func xfSsrfHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-ssrf
	http.Get(xfSsrfParam(r))
}

func (a *xfSsrfAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-ssrf
	http.Get(v)
}

// A function that returns an *http.Response works on an outgoing request.
func xfSsrfForward(r *http.Request) (*http.Response, error) {
	// ok: go-ssrf
	http.Get(r.URL.Query().Get("v"))
	return nil, nil
}

// A record loaded from the database by a key of the request holds what the
// application stored, not the key (real case: an identity server's
// GetApplication(id) followed by the application's configured table or URL).
type xfSsrfApp struct {
	Owner, Name, Target string
}

type xfSsrfEngine struct{}

func (e *xfSsrfEngine) Get(rec interface{}) (bool, error) { return true, nil }

var xfSsrfOrmer = &xfSsrfEngine{}

func xfSsrfGetApp(owner, name string) (*xfSsrfApp, error) {
	app := xfSsrfApp{Owner: owner, Name: name}
	if _, err := xfSsrfOrmer.Get(&app); err != nil {
		return nil, err
	}
	return &app, nil
}

func xfSsrfLoadedRecord(w http.ResponseWriter, r *http.Request) {
	app, _ := xfSsrfGetApp("org", r.URL.Query().Get("id"))
	// ok: go-ssrf
	http.Get(app.Target)
}

func xfSsrfBuiltRecord(w http.ResponseWriter, r *http.Request) {
	app := xfSsrfApp{Target: r.URL.Query().Get("t")}
	// ruleid: go-ssrf
	http.Get(app.Target)
}

// The request context an application wraps around the request (macaron,
// flamego, a Git forge's *context.Context).
func xfSsrfAppContext(c *context.Context) {
	// ruleid: go-ssrf
	http.Get(c.Query("ref"))
	// ruleid: go-ssrf
	http.Get(c.Params(":name"))
	// ruleid: go-ssrf
	http.Get(c.Req.URL.Query().Get("x"))
	// What the middleware loaded for the route is not the request value.
	// ok: go-ssrf
	http.Get(c.Repo.Name)
}

// The standard library's context carries no request value.
func xfSsrfStdContext(ctx context.Context, name string) {
	// ok: go-ssrf
	http.Get(name)
}

// The hash an authentication helper computes over the body, and a timeout
// read from a parameter, carry no text of the request (real case: an object
// store's signature check and its network performance test).
func xfSsrfBodySum(r *http.Request) string {
	payload, _ := io.ReadAll(r.Body)
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}

func xfSsrfSigned(w http.ResponseWriter, r *http.Request) {
	sum := xfSsrfBodySum(r)
	// ok: go-ssrf
	http.Get(upstreamURL + "?sum=" + sum)
	_ = sum
	// ok: go-ssrf
	http.Get(sum)
}

func xfSsrfPerf(w http.ResponseWriter, r *http.Request) {
	duration, _ := time.ParseDuration(r.Form.Get("duration"))
	ctx, cancel := context.WithTimeout(r.Context(), duration)
	defer cancel()
	target := xfSsrfPeer(ctx)
	// ok: go-ssrf
	http.NewRequestWithContext(ctx, http.MethodPost, target, nil)
}

func xfSsrfPeer(ctx context.Context) string { return peers.Lookup(ctx) }
