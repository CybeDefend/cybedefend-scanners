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
