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
