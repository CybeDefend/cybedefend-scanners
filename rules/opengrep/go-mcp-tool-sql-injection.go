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
