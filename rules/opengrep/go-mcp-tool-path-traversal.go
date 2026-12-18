//go:build ignore

// Annotated test file for go-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
package tools

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const root = "/srv/workspace"

func handleRead(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	path, err := request.RequireString("path")
	if err != nil {
		return nil, err
	}
	// ruleid: go-mcp-tool-path-traversal
	data, err := os.ReadFile(path)
	return mcp.NewToolResultText(string(data)), err
}

func register(s *server.MCPServer) {
	s.AddTool(mcp.NewTool("write"), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := request.GetArguments()
		name, _ := args["name"].(string)
		target := filepath.Join(root, name)
		// ruleid: go-mcp-tool-path-traversal
		err := os.WriteFile(target, []byte("x"), 0o644)
		return nil, err
	})
}

type DeleteInput struct {
	Path string `json:"path"`
}

func handleDelete(ctx context.Context, req *mcp.CallToolRequest, in DeleteInput) (*mcp.CallToolResult, any, error) {
	// ruleid: go-mcp-tool-path-traversal
	return nil, nil, os.RemoveAll(filepath.Join(root, in.Path))
}

func handleList(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	dir := request.GetString("dir", ".")
	// ruleid: go-mcp-tool-path-traversal
	entries, err := os.ReadDir(dir)
	_ = entries
	return nil, err
}

func handleConfined(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("path", "")
	abs, err := filepath.Abs(filepath.Join(root, name))
	if err != nil || !strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		return mcp.NewToolResultError("access denied"), nil
	}
	// ok: go-mcp-tool-path-traversal
	data, err := os.ReadFile(abs)
	return mcp.NewToolResultText(string(data)), err
}

func (s *FS) handleValidated(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	path := request.GetString("path", "")
	validPath, err := s.validatePath(path)
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	// ok: go-mcp-tool-path-traversal
	data, err := os.ReadFile(validPath)
	return mcp.NewToolResultText(string(data)), err
}

func handleBase(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	// ok: go-mcp-tool-path-traversal
	data, err := os.ReadFile(filepath.Join(root, filepath.Base(name)))
	return mcp.NewToolResultText(string(data)), err
}

func handleRoot(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := request.GetString("name", "")
	r, err := os.OpenRoot(root)
	if err != nil {
		return nil, err
	}
	// os.Root refuses names that leave the directory.
	// ok: go-mcp-tool-path-traversal
	f, err := r.Open(name)
	_ = f
	return nil, err
}

func handleFixed(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// ok: go-mcp-tool-path-traversal
	data, err := os.ReadFile("/srv/workspace/README.md")
	return mcp.NewToolResultText(string(data)), err
}

func notATool(path string) ([]byte, error) {
	// ok: go-mcp-tool-path-traversal
	return os.ReadFile(path)
}

// ---- Adversarial cases ----

func r5ReadNote(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name, _ := request.RequireString("name")
	// ruleid: go-mcp-tool-path-traversal
	data, err := os.ReadFile(filepath.Join(notesDir, name))
	if err != nil {
		return nil, err
	}
	return mcp.NewToolResultText(string(data)), nil
}

func r5ReadNoteLocal(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name, _ := request.RequireString("name")
	if !filepath.IsLocal(name) {
		return mcp.NewToolResultError("invalid name"), nil
	}
	// ok: go-mcp-tool-path-traversal
	data, _ := os.ReadFile(filepath.Join(notesDir, name))
	return mcp.NewToolResultText(string(data)), nil
}

func r5ReadNoteBase(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name := filepath.Base(request.GetString("name", ""))
	// ok: go-mcp-tool-path-traversal
	data, _ := os.ReadFile(filepath.Join(notesDir, name))
	return mcp.NewToolResultText(string(data)), nil
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfMcpToolPathTraversalAllowed = []string{"a", "b"}

const xfMcpToolPathTraversalPublicHost = "www.example.com"

func xfMcpToolPathTraversalSink(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(v)
}

func xfMcpToolPathTraversalToolA(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolPathTraversalSink(v, ctx)
	return nil, nil
}

func xfMcpToolPathTraversalIdent(v string) string { return v }

func xfMcpToolPathTraversalConst(v string) string { return "fixed" }

func xfMcpToolPathTraversalToolB(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(xfMcpToolPathTraversalIdent(v))
	return nil, nil
}

func xfMcpToolPathTraversalToolC(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ok: go-mcp-tool-path-traversal
	os.ReadFile(xfMcpToolPathTraversalConst(v))
	return nil, nil
}

func xfMcpToolPathTraversalClean(v string, ctx context.Context) {
	if !slices.Contains(xfMcpToolPathTraversalAllowed, v) {
		return
	}
	// ok: go-mcp-tool-path-traversal
	os.ReadFile(v)
}

func xfMcpToolPathTraversalToolD(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolPathTraversalClean(v, ctx)
	return nil, nil
}

type xfMcpToolPathTraversalService struct{}

func (s *xfMcpToolPathTraversalService) Run(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(v)
}

func (s *xfMcpToolPathTraversalService) Build(v string) string { return "x" + v }

type xfMcpToolPathTraversalRunner interface {
	Do(v string, ctx context.Context)
}

type xfMcpToolPathTraversalImpl struct{}

func (xfMcpToolPathTraversalImpl) Do(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(v)
}

type xfMcpToolPathTraversalAPI struct {
	svc    *xfMcpToolPathTraversalService
	runner xfMcpToolPathTraversalRunner
	store  xfMcpToolPathTraversalStore
}

func (a *xfMcpToolPathTraversalAPI) toolE(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.svc.Run(v, ctx)
	return nil, nil
}

func (a *xfMcpToolPathTraversalAPI) toolH(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.runner.Do(v, ctx)
	return nil, nil
}

func xfMcpToolPathTraversalInner(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(v)
}

func xfMcpToolPathTraversalOuter(v string, ctx context.Context) { xfMcpToolPathTraversalInner(v, ctx) }

func xfMcpToolPathTraversalToolF(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolPathTraversalOuter(v, ctx)
	return nil, nil
}

func (a *xfMcpToolPathTraversalAPI) toolI(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(v)
	if err != nil {
		return nil, err
	}
	// ok: go-mcp-tool-path-traversal
	os.ReadFile(row.Name)
	return nil, nil
}

func (a *xfMcpToolPathTraversalAPI) toolJ(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	built := a.svc.Build(v)
	// ruleid: go-mcp-tool-path-traversal
	os.ReadFile(built)
	return nil, nil
}

// Pass 2: a typed handler registered through an adapter.
type p2Export struct {
	File string
}

func (e *p2Export) save() error {
	// ruleid: go-mcp-tool-path-traversal
	_, err := os.Create(e.File)
	return err
}

func p2Register(srv *mcp.Server, tool *mcp.Tool) {
	mcp.AddTool(srv, tool, adapt.Handler("export", func(in p2Export, w *os.File) error {
		return in.save()
	}))
}

type p2Report struct {
	File string
}

func (r *p2Report) save() error {
	// ok: go-mcp-tool-path-traversal
	_, err := os.Create(r.File)
	return err
}

// the same adapter outside a tool registration
func p2Schedule(jobs *scheduler) {
	jobs.Add("report", adapt.Handler("report", func(in p2Report, w *os.File) error {
		return in.save()
	}))
}
