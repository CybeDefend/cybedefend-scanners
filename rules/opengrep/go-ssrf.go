//go:build ignore

// Annotated test file for go-ssrf. Deliberately vulnerable: do not run.
package sample

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"testing"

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

// Pass 2: binders given a pointer, binding helpers of the application, the
// form a Git forge binds into the handler, connect-go, streaming RPCs, hertz
// and websocket messages.
type p2Form struct {
	Name string `json:"name"`
}

type p2Server struct{}

func p2BindPointer(c *gin.Context) {
	in := new(p2Form)
	if err := c.ShouldBindJSON(in); err != nil {
		return
	}
	// ruleid: go-ssrf
	http.Get(in.Name)
}

func p2BindHelper(c *gin.Context) {
	var in p2Form
	if err := helper.CheckBindAndValidate(&in, c); err != nil {
		return
	}
	// ruleid: go-ssrf
	http.Get(in.Name)
}

func p2DecodeHelper(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := decodeJSON(w, r, &in); err != nil {
		return
	}
	// ruleid: go-ssrf
	http.Get(in.Name)
}

func p2DecodeBody(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := render.DecodeJSON(r.Body, &in); err != nil {
		return
	}
	// ruleid: go-ssrf
	http.Get(in.Name)
}

// a helper that loads a record for the handler is not a binder
func p2LoadHelper(c *gin.Context) {
	var rec p2Form
	if err := records.LoadInto(c, &rec); err != nil {
		return
	}
	// ok: go-ssrf
	http.Get(rec.Name)
}

func p2ForgeForm(ctx *context.Context, f form.NewRepo) {
	// ruleid: go-ssrf
	http.Get(f.Name)
}

// a service handed to the handler by the injector is not a form
func p2ForgeService(ctx *context.Context, st store.Repos) {
	// ok: go-ssrf
	http.Get(st.Name)
}

func (s *p2Server) p2Connect(ctx context.Context, req *connect.Request[pb.ReadRequest]) (*connect.Response[pb.ReadResponse], error) {
	// ruleid: go-ssrf
	http.Get(req.Msg.Name)
	return nil, nil
}

func (s *p2Server) p2Stream(stream pb.Files_UploadServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	// ruleid: go-ssrf
	http.Get(msg.Name)
	return nil
}

func p2Hertz(ctx context.Context, c *app.RequestContext) {
	// ruleid: go-ssrf
	http.Get(c.Query("name"))
}

func p2Websocket(conn *websocket.Conn) {
	_, msg, err := conn.ReadMessage()
	if err != nil {
		return
	}
	// ruleid: go-ssrf
	http.Get(string(msg))
}

// Pass 2, engine limit: one field set from the request taints the whole
// record once the record is returned through a pointer.
type p2Tenant struct {
	Org     string
	Webhook string
}

func p2LoadTenant(org string) *p2Tenant {
	tenant := p2Tenant{}
	engine.Get(&tenant)
	tenant.Org = org
	return &tenant
}

func p2TenantHook(c *gin.Context) {
	tenant := p2LoadTenant(c.Query("org"))
	// todook: go-ssrf
	http.Get(tenant.Webhook)
	// ruleid: go-ssrf
	http.Get(tenant.Org)
}

// Pass 2: a format that starts with a literal path segment builds a path.
type p2Client struct{ addr string }

func (x *p2Client) p2PathOnly(c *gin.Context) {
	// ok: go-ssrf
	http.Get(x.addr + fmt.Sprintf("/v1/tokens/%v", c.Query("id")))
	// ruleid: go-ssrf
	http.Get(c.Query("host") + fmt.Sprintf("/v1/tokens/%v", c.Query("id")))
	// ruleid: go-ssrf
	http.Get(fmt.Sprintf("%s/v1/tokens", c.Query("host")))
}

// Pass 3: the target of a reverse proxy.
func p3Proxy(w http.ResponseWriter, r *http.Request) {
	target, _ := url.Parse(r.URL.Query().Get("upstream"))
	// ruleid: go-ssrf
	httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
	fixed, _ := url.Parse("http://backend.internal:8080")
	// ok: go-ssrf
	httputil.NewSingleHostReverseProxy(fixed).ServeHTTP(w, r)
}

// Pass 3: a gRPC method whose receiver has no name.
type p3LinkService struct{}

func (*p3LinkService) GetLinkMetadata(_ context.Context, request *v1pb.GetLinkMetadataRequest) (*v1pb.LinkMetadata, error) {
	// ruleid: go-ssrf
	http.Get(request.Link)
	// ok: go-ssrf
	http.Get("https://status.example.com/health")
	return nil, nil
}

// Pass 4: the path of the incoming request joined to a host the server
// chose; the host taken from the request is still reported.
func p4JoinPath(a string, b string) string {
	if !strings.HasPrefix(b, "/") {
		b = "/" + b
	}
	return a + b
}

func p4ForwardToSite(w http.ResponseWriter, r *http.Request) {
	target, _ := url.Parse(p4JoinPath(siteHost(), r.RequestURI))
	// ok: go-ssrf
	httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
}

func p4ForwardToParam(w http.ResponseWriter, r *http.Request) {
	target, _ := url.Parse(p4JoinPath(r.URL.Query().Get("host"), r.RequestURI))
	// ruleid: go-ssrf
	httputil.NewSingleHostReverseProxy(target).ServeHTTP(w, r)
}

// Pass 4: the handler of a test helper kept outside a _test.go file.
func p4NewRecordingProxy(t *testing.T, upstream string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go-ssrf
		resp, _ := http.Get(r.URL.Query().Get("url"))
		defer resp.Body.Close()
	})
}
