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
