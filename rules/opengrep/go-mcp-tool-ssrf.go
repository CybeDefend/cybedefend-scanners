//go:build ignore

// Annotated test file for go-mcp-tool-ssrf. Deliberately vulnerable: do not run.
package tools

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/mark3labs/mcp-go/mcp"
)

const apiBase = "https://api.weather.gov"

func handleFetch(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := request.RequireString("url")
	if err != nil {
		return nil, err
	}
	// ruleid: go-mcp-tool-ssrf
	resp, err := http.Get(target)
	_ = resp
	return nil, err
}

type HookInput struct {
	Endpoint string `json:"endpoint"`
}

func handleHook(ctx context.Context, req *mcp.CallToolRequest, in HookInput) (*mcp.CallToolResult, any, error) {
	// ruleid: go-mcp-tool-ssrf
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+in.Endpoint+"/hook", nil)
	_ = r
	return nil, nil, err
}

func handleClient(ctx context.Context, request mcp.CallToolRequest, client *http.Client) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	// ruleid: go-mcp-tool-ssrf
	resp, err := client.Get(u)
	_ = resp
	return nil, err
}

func handleForecast(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	lat := request.GetString("lat", "")
	// The host is fixed: the argument only fills the path.
	// ok: go-mcp-tool-ssrf
	resp, err := http.Get(fmt.Sprintf("https://api.weather.gov/points/%s", lat))
	_ = resp
	return nil, err
}

func handleBase(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	state := request.GetString("state", "")
	// ok: go-mcp-tool-ssrf
	resp, err := http.Get(apiBase + "/alerts?area=" + url.QueryEscape(state))
	_ = resp
	return nil, err
}

func handleChecked(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	u := request.GetString("url", "")
	if err := validateURL(u); err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	// ok: go-mcp-tool-ssrf
	resp, err := http.Get(u)
	_ = resp
	return nil, err
}

func notATool(u string) {
	// ok: go-mcp-tool-ssrf
	http.Get(u)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfMcpToolSsrfAllowed = []string{"a", "b"}

const xfMcpToolSsrfPublicHost = "www.example.com"

func xfMcpToolSsrfSink(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-ssrf
	http.Get(v)
}

func xfMcpToolSsrfToolA(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSsrfSink(v, ctx)
	return nil, nil
}

func xfMcpToolSsrfIdent(v string) string { return v }

func xfMcpToolSsrfConst(v string) string { return "fixed" }

func xfMcpToolSsrfToolB(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ruleid: go-mcp-tool-ssrf
	http.Get(xfMcpToolSsrfIdent(v))
	return nil, nil
}

func xfMcpToolSsrfToolC(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ok: go-mcp-tool-ssrf
	http.Get(xfMcpToolSsrfConst(v))
	return nil, nil
}

func xfMcpToolSsrfClean(v string, ctx context.Context) {
	if !slices.Contains(xfMcpToolSsrfAllowed, v) {
		return
	}
	// ok: go-mcp-tool-ssrf
	http.Get(v)
}

func xfMcpToolSsrfToolD(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSsrfClean(v, ctx)
	return nil, nil
}

type xfMcpToolSsrfService struct{}

func (s *xfMcpToolSsrfService) Run(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-ssrf
	http.Get(v)
}

func (s *xfMcpToolSsrfService) Build(v string) string { return "x" + v }

type xfMcpToolSsrfRunner interface {
	Do(v string, ctx context.Context)
}

type xfMcpToolSsrfImpl struct{}

func (xfMcpToolSsrfImpl) Do(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-ssrf
	http.Get(v)
}

type xfMcpToolSsrfAPI struct {
	svc    *xfMcpToolSsrfService
	runner xfMcpToolSsrfRunner
	store  xfMcpToolSsrfStore
}

func (a *xfMcpToolSsrfAPI) toolE(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.svc.Run(v, ctx)
	return nil, nil
}

func (a *xfMcpToolSsrfAPI) toolH(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.runner.Do(v, ctx)
	return nil, nil
}

func xfMcpToolSsrfInner(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-ssrf
	http.Get(v)
}

func xfMcpToolSsrfOuter(v string, ctx context.Context) { xfMcpToolSsrfInner(v, ctx) }

func xfMcpToolSsrfToolF(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSsrfOuter(v, ctx)
	return nil, nil
}

func (a *xfMcpToolSsrfAPI) toolI(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(v)
	if err != nil {
		return nil, err
	}
	// ok: go-mcp-tool-ssrf
	http.Get(row.Name)
	return nil, nil
}

func (a *xfMcpToolSsrfAPI) toolJ(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	built := a.svc.Build(v)
	// ruleid: go-mcp-tool-ssrf
	http.Get(built)
	return nil, nil
}
