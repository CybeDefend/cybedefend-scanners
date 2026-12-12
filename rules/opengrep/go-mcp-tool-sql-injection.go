//go:build ignore

// Annotated test file for go-mcp-tool-sql-injection. Deliberately vulnerable: do not run.
package tools

import (
	"context"
	"database/sql"
	"fmt"
	"slices"

	"github.com/mark3labs/mcp-go/mcp"
)

var db *sql.DB
var tables = []string{"users", "orders"}

func handleQuery(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	query, err := request.RequireString("query")
	if err != nil {
		return nil, err
	}
	// ruleid: go-mcp-tool-sql-injection
	rows, err := db.QueryContext(ctx, query)
	_ = rows
	return nil, err
}

func handleFind(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	email := request.GetString("email", "")
	q := fmt.Sprintf("SELECT id FROM users WHERE email = '%s'", email)
	// ruleid: go-mcp-tool-sql-injection
	row := db.QueryRow(q)
	_ = row
	return nil, nil
}

type CountInput struct {
	Table string `json:"table"`
}

func (s *Store) handleCount(ctx context.Context, req *mcp.CallToolRequest, in CountInput) (*mcp.CallToolResult, any, error) {
	// ruleid: go-mcp-tool-sql-injection
	_, err := s.conn.ExecContext(ctx, "DELETE FROM "+in.Table)
	return nil, nil, err
}

func handleBound(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	email := request.GetString("email", "")
	// ok: go-mcp-tool-sql-injection
	row := db.QueryRowContext(ctx, "SELECT id FROM users WHERE email = ?", email)
	_ = row
	return nil, nil
}

func handleTable(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	table := request.GetString("table", "")
	if !slices.Contains(tables, table) {
		return mcp.NewToolResultError("unknown table"), nil
	}
	// ok: go-mcp-tool-sql-injection
	row := db.QueryRow("SELECT count(*) FROM " + table)
	_ = row
	return nil, nil
}

func handleLimit(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	limit := request.GetInt("limit", 10)
	// ok: go-mcp-tool-sql-injection
	rows, err := db.Query(fmt.Sprintf("SELECT * FROM events LIMIT %d", limit))
	_ = rows
	return nil, err
}

func notATool(query string) {
	// ok: go-mcp-tool-sql-injection
	db.Query(query)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfMcpToolSqlInjectionAllowed = []string{"a", "b"}

const xfMcpToolSqlInjectionPublicHost = "www.example.com"

func xfMcpToolSqlInjectionSink(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+v+"'")
}

func xfMcpToolSqlInjectionToolA(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSqlInjectionSink(v, ctx)
	return nil, nil
}

func xfMcpToolSqlInjectionIdent(v string) string { return v }

func xfMcpToolSqlInjectionConst(v string) string { return "fixed" }

func xfMcpToolSqlInjectionToolB(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+xfMcpToolSqlInjectionIdent(v)+"'")
	return nil, nil
}

func xfMcpToolSqlInjectionToolC(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ok: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+xfMcpToolSqlInjectionConst(v)+"'")
	return nil, nil
}

func xfMcpToolSqlInjectionClean(v string, ctx context.Context) {
	if !slices.Contains(xfMcpToolSqlInjectionAllowed, v) {
		return
	}
	// ok: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+v+"'")
}

func xfMcpToolSqlInjectionToolD(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSqlInjectionClean(v, ctx)
	return nil, nil
}

type xfMcpToolSqlInjectionService struct{}

func (s *xfMcpToolSqlInjectionService) Run(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+v+"'")
}

func (s *xfMcpToolSqlInjectionService) Build(v string) string { return "x" + v }

type xfMcpToolSqlInjectionRunner interface {
	Do(v string, ctx context.Context)
}

type xfMcpToolSqlInjectionImpl struct{}

func (xfMcpToolSqlInjectionImpl) Do(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+v+"'")
}

type xfMcpToolSqlInjectionAPI struct {
	svc    *xfMcpToolSqlInjectionService
	runner xfMcpToolSqlInjectionRunner
	store  xfMcpToolSqlInjectionStore
}

func (a *xfMcpToolSqlInjectionAPI) toolE(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.svc.Run(v, ctx)
	return nil, nil
}

func (a *xfMcpToolSqlInjectionAPI) toolH(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.runner.Do(v, ctx)
	return nil, nil
}

func xfMcpToolSqlInjectionInner(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+v+"'")
}

func xfMcpToolSqlInjectionOuter(v string, ctx context.Context) { xfMcpToolSqlInjectionInner(v, ctx) }

func xfMcpToolSqlInjectionToolF(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolSqlInjectionOuter(v, ctx)
	return nil, nil
}

func (a *xfMcpToolSqlInjectionAPI) toolI(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(v)
	if err != nil {
		return nil, err
	}
	// ok: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+row.Name+"'")
	return nil, nil
}

func (a *xfMcpToolSqlInjectionAPI) toolJ(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	built := a.svc.Build(v)
	// ruleid: go-mcp-tool-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE n = '"+built+"'")
	return nil, nil
}
