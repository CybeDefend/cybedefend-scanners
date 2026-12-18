//go:build ignore

// Annotated test file for go-open-redirect. Deliberately vulnerable: do not run.
package sample

import (
	"fmt"
	"net/http"
	"net/url"

	"context"
	"github.com/aws/aws-lambda-go/events"
	"github.com/beego/beego/v2/server/web"
	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/kataras/iris/v12"
	"github.com/labstack/echo/v4"
	"strings"
)

func login(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	// ruleid: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func loginForm(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, r.FormValue("return_to"), http.StatusSeeOther)
}

func header(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	w.Header().Set("Location", r.URL.Query().Get("u"))
	w.WriteHeader(http.StatusFound)
}

func slashOnly(w http.ResponseWriter, r *http.Request) {
	// "/" + "/evil.example" is "//evil.example", a different host.
	// ruleid: go-open-redirect
	http.Redirect(w, r, "/"+r.FormValue("p"), http.StatusFound)
}

func ginRedirect(c *gin.Context) {
	// ruleid: go-open-redirect
	c.Redirect(http.StatusFound, c.Query("redirect"))
}

func echoRedirect(c echo.Context) error {
	// ruleid: go-open-redirect
	return c.Redirect(http.StatusFound, c.QueryParam("to"))
}

func fixedPath(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, "/projects/"+r.FormValue("id"), http.StatusFound)
}

func fixedPathFormat(c *gin.Context) {
	// ok: go-open-redirect
	c.Redirect(http.StatusFound, fmt.Sprintf("/users/%s/settings", c.Param("name")))
}

func fixedHost(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, "https://docs.example.com/search?q="+url.QueryEscape(r.FormValue("q")), http.StatusFound)
}

func constant(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, "/login", http.StatusFound)
}

func checked(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !isSafeRedirect(next) {
		next = "/"
	}
	// ok: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func fromConfig(w http.ResponseWriter, r *http.Request, home string) {
	// ok: go-open-redirect
	http.Redirect(w, r, home, http.StatusFound)
}

func selfURL(w http.ResponseWriter, r *http.Request) {
	// Redirect to the same path on this host over HTTPS.
	// ok: go-open-redirect
	http.Redirect(w, r, "https://example.com"+r.URL.Path, http.StatusMovedPermanently)
}

func httpsUpgrade(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
}

func toCanonicalHost(dest string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// dest is configuration; the request only adds the path and query.
		target := dest + r.URL.Path
		if len(r.URL.RawQuery) > 0 {
			target += "?" + r.URL.RawQuery
		}
		// ok: go-open-redirect
		http.Redirect(w, r, target, http.StatusTemporaryRedirect)
	}
}

func viaService(w http.ResponseWriter, r *http.Request) {
	// The service builds the URL (for example an OAuth authorization URL); the request value is one input.
	authURL, _ := app.GetOAuthLoginEndpoint(r.Context(), r.FormValue("service"))
	// ok: go-open-redirect
	http.Redirect(w, r, authURL, http.StatusFound)
}

func validatedBy(w http.ResponseWriter, r *http.Request) {
	redirect := r.FormValue("redirect")
	if !httplib.IsCurrentSiteURL(r.Context(), redirect) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// ok: go-open-redirect
	w.Header().Set("Location", redirect)
}

var landing = map[string]string{"a": "/welcome", "b": "/start"}

func mapLookup(w http.ResponseWriter, r *http.Request) {
	// The request value only selects a key of a fixed map.
	// ok: go-open-redirect
	http.Redirect(w, r, landing[r.FormValue("campaign")], http.StatusFound)
}

func shortCircuit(w http.ResponseWriter, r *http.Request) {
	redirect := r.FormValue("redirect")
	if r.Method != http.MethodPost || !httplib.IsCurrentSiteURL(r.Context(), redirect) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	// ok: go-open-redirect
	w.Header().Set("Location", redirect)
}

func hostCompared(w http.ResponseWriter, r *http.Request, site *url.URL) {
	u, _ := url.Parse(r.FormValue("url"))
	if u.Host != site.Host {
		return
	}
	// ok: go-open-redirect
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func queryAppended(w http.ResponseWriter, r *http.Request, site string) {
	q := map[string]string{"redirect_to": r.FormValue("redirect_to")}
	// The request value only becomes a query parameter of a fixed URL.
	// ok: go-open-redirect
	http.Redirect(w, r, utils.AppendQueryParamsToURL(site+"/login/desktop", q), http.StatusFound)
}

func fiberRedirect(c *fiber.Ctx) error {
	// ruleid: go-open-redirect
	return c.Redirect(c.Query("next"))
}

func fiberRedirectLocal(c *fiber.Ctx) error {
	// ok: go-open-redirect
	return c.Redirect("/login?next=" + url.QueryEscape(c.Query("next")))
}

// ---- Adversarial cases ----

func r5Next(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if next == "" {
		next = "/"
	}
	// ruleid: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func r5Referer(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, r.Header.Get("Referer"), http.StatusSeeOther)
}

func r5PrefixOnly(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	// A leading-slash test still lets //evil.example through.
	if strings.HasPrefix(next, "/") {
		// ruleid: go-open-redirect
		http.Redirect(w, r, next, http.StatusFound)
	}
}

func r5LocalOnly(w http.ResponseWriter, r *http.Request) {
	next := r.FormValue("next")
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.Contains(next, "\\") {
		next = "/"
	}
	// ok: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func r5ParsedHost(w http.ResponseWriter, r *http.Request) {
	u, err := url.Parse(r.FormValue("next"))
	if err != nil || u.Host != "" || u.Scheme != "" {
		http.Error(w, "bad redirect", 400)
		return
	}
	// ok: go-open-redirect
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func r5SamePath(w http.ResponseWriter, r *http.Request) {
	// Trailing-slash normalisation: a request for //evil.example/ is sent to //evil.example.
	// ruleid: go-open-redirect
	http.Redirect(w, r, strings.TrimSuffix(r.URL.Path, "/"), http.StatusMovedPermanently)
}

func r5HTTPS(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, "/login?return="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
}

func r5Iris(ctx iris.Context) {
	// ruleid: go-open-redirect
	ctx.Redirect(ctx.URLParam("next"), iris.StatusFound)
}

func r5Fiber3(c fiber.Ctx) error {
	// ruleid: go-open-redirect
	return c.Redirect().To(c.Query("next"))
}

func (c *r5Controller) Get() {
	// ruleid: go-open-redirect
	c.Redirect(c.GetString("next"), 302)
}

func r5ParsedPath(w http.ResponseWriter, r *http.Request) {
	next := "/"
	u, err := url.Parse(r.FormValue("next"))
	if err == nil && u.Path != "" {
		// The path of //evil.example//x is //x: still protocol-relative.
		next = u.Path
	}
	// ruleid: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func r5ForcedSlash(w http.ResponseWriter, r *http.Request) {
	next := "/"
	u, err := url.Parse(r.FormValue("next"))
	if err == nil && u.EscapedPath() != "" {
		next = "/" + strings.TrimLeft(u.EscapedPath(), "/")
	}
	// ok: go-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func r5SlashMiddleware(w http.ResponseWriter, r *http.Request) {
	p := "/" + strings.Trim(r.URL.Path, "/")
	if r.URL.RawQuery != "" {
		p = fmt.Sprintf("%s?%s", p, r.URL.RawQuery)
	}
	// ok: go-open-redirect
	http.Redirect(w, r, p, http.StatusMovedPermanently)
}

func r5Wrapper(w http.ResponseWriter, r *http.Request) {
	target := r.FormValue("redirect_url")
	if u, err := url.Parse(target); err == nil && !u.IsAbs() {
		// Not absolute still allows //evil.example.
		// ruleid: go-open-redirect
		html.Redirect(w, r, target)
		return
	}
	if target != "" && urllib.IsRelativePath(target) {
		// ok: go-open-redirect
		html.Redirect(w, r, target)
	}
}

func r5PickConstant(c *gin.Context) {
	action := c.Query("action")
	// Both targets are constants; the request only selects one.
	// ok: go-open-redirect
	c.Redirect(http.StatusFound, ifOr(action == "bind", "/profile?linked=true", "/login?linked=true"))
}

func r5RedirectURI(c *gin.Context) {
	target := strings.TrimSpace(c.Query("redirect_uri"))
	if strings.Contains(target, "?") {
		target += "&ok=1"
	} else {
		target += "?ok=1"
	}
	// ruleid: go-open-redirect
	c.Redirect(http.StatusTemporaryRedirect, target)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfOpenRedirectAllowed = []string{"a", "b"}

const xfOpenRedirectPublicHost = "www.example.com"

func xfOpenRedirectSink(v string, w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

func xfOpenRedirectHandlerA(w http.ResponseWriter, r *http.Request) {
	xfOpenRedirectSink(r.URL.Query().Get("v"), w, r)
}

func xfOpenRedirectIdent(v string) string { return v }

func xfOpenRedirectConst(v string) string { return "fixed" }

func xfOpenRedirectHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, xfOpenRedirectIdent(r.URL.Query().Get("v")), http.StatusFound)
}

func xfOpenRedirectHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-open-redirect
	http.Redirect(w, r, xfOpenRedirectConst(r.URL.Query().Get("v")), http.StatusFound)
}

func xfOpenRedirectClean(v string, w http.ResponseWriter, r *http.Request) {
	if !slices.Contains(xfOpenRedirectAllowed, v) {
		return
	}
	// ok: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

func xfOpenRedirectHandlerD(w http.ResponseWriter, r *http.Request) {
	xfOpenRedirectClean(r.URL.Query().Get("v"), w, r)
}

type xfOpenRedirectService struct{}

func (s *xfOpenRedirectService) Run(v string, w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

func (s *xfOpenRedirectService) Build(v string) string { return "x" + v }

type xfOpenRedirectRunner interface {
	Do(v string, w http.ResponseWriter, r *http.Request)
}

type xfOpenRedirectImpl struct{}

func (xfOpenRedirectImpl) Do(v string, w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

type xfOpenRedirectAPI struct {
	svc    *xfOpenRedirectService
	runner xfOpenRedirectRunner
	store  xfOpenRedirectStore
}

func (a *xfOpenRedirectAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w, r)
}

func (a *xfOpenRedirectAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w, r)
}

func xfOpenRedirectInner(v string, w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

func xfOpenRedirectOuter(v string, w http.ResponseWriter, r *http.Request) {
	xfOpenRedirectInner(v, w, r)
}

func xfOpenRedirectHandlerF(w http.ResponseWriter, r *http.Request) {
	xfOpenRedirectOuter(r.URL.Query().Get("v"), w, r)
}

func (a *xfOpenRedirectAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-open-redirect
	http.Redirect(w, r, row.Name, http.StatusFound)
}

func (a *xfOpenRedirectAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-open-redirect
	http.Redirect(w, r, built, http.StatusFound)
}

// A helper that reads the request for the handlers.
func xfOpenRedirectParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfOpenRedirectAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfOpenRedirectHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-open-redirect
	http.Redirect(w, r, xfOpenRedirectParam(r), http.StatusFound)
}

func (a *xfOpenRedirectAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-open-redirect
	http.Redirect(w, r, v, http.StatusFound)
}

// A function that returns an *http.Response works on an outgoing request.
func xfOpenRedirectForward(r *http.Request) (*http.Response, error) {
	// ok: go-open-redirect
	http.Redirect(w, r, r.URL.Query().Get("v"), http.StatusFound)
	return nil, nil
}
