//go:build ignore

// Annotated test file for go-open-redirect. Deliberately vulnerable: do not run.
package sample

import (
	"fmt"
	"net/http"
	"net/url"

	"context"
	"github.com/aws/aws-lambda-go/events"
	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/labstack/echo/v4"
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
