//go:build ignore

// Annotated test file for go-mcp-tool-command-injection. Deliberately vulnerable: do not run.
package tools

import (
	"context"
	"os/exec"
	"slices"
	"strconv"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

var allowedServices = []string{"nginx", "redis"}

func handleRun(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	command, err := request.RequireString("command")
	if err != nil {
		return mcp.NewToolResultError(err.Error()), nil
	}
	// ruleid: go-mcp-tool-command-injection
	out, err := exec.CommandContext(ctx, "bash", "-c", command).CombinedOutput()
	return mcp.NewToolResultText(string(out)), err
}

func register(s *server.MCPServer) {
	s.AddTool(mcp.NewTool("grep"), func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		pattern := request.GetString("pattern", "")
		script := "grep -rn '" + pattern + "' ."
		// ruleid: go-mcp-tool-command-injection
		out, _ := exec.Command("sh", "-c", script).Output()
		return mcp.NewToolResultText(string(out)), nil
	})
}

type RunInput struct {
	Program string `json:"program"`
	Arg     string `json:"arg"`
}

func registerSDK(srv *sdk.Server) {
	sdk.AddTool(srv, &sdk.Tool{Name: "run"}, func(ctx context.Context, req *sdk.CallToolRequest, in RunInput) (*sdk.CallToolResult, any, error) {
		// ruleid: go-mcp-tool-command-injection
		out, err := exec.Command(in.Program, in.Arg).Output()
		return &sdk.CallToolResult{}, string(out), err
	})
}

func (h *Handlers) restart(ctx context.Context, req *mcp.CallToolRequest, in RunInput) (*mcp.CallToolResult, any, error) {
	// ruleid: go-mcp-tool-command-injection
	err := exec.Command("/bin/sh", "-c", "systemctl restart "+in.Arg).Run()
	return nil, nil, err
}

func handleArgv(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	branch := request.GetString("branch", "main")
	// A fixed program; the value is one argument, no shell parses it.
	// ok: go-mcp-tool-command-injection
	out, _ := exec.Command("git", "log", "--oneline", "--", branch).Output()
	return mcp.NewToolResultText(string(out)), nil
}

func handleAllowed(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	svc := request.GetString("service", "")
	if !slices.Contains(allowedServices, svc) {
		return mcp.NewToolResultError("unknown service"), nil
	}
	// ok: go-mcp-tool-command-injection
	err := exec.Command("sh", "-c", "systemctl restart "+svc).Run()
	return nil, err
}

func handleNumber(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	n := request.GetInt("lines", 10)
	// ok: go-mcp-tool-command-injection
	out, _ := exec.Command("sh", "-c", "tail -n "+strconv.Itoa(n)+" /var/log/app.log").Output()
	return mcp.NewToolResultText(string(out)), nil
}

func handleFixed(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	// ok: go-mcp-tool-command-injection
	out, _ := exec.Command("sh", "-c", "uptime").Output()
	return mcp.NewToolResultText(string(out)), nil
}

func notATool(command string) {
	// ok: go-mcp-tool-command-injection
	exec.Command("sh", "-c", command).Run()
}

// ---- Adversarial cases ----

func r5Require(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	target, err := request.RequireString("target")
	if err != nil {
		return nil, err
	}
	// ruleid: go-mcp-tool-command-injection
	out, _ := exec.CommandContext(ctx, "bash", "-c", "nmap -sV "+target).Output()
	return mcp.NewToolResultText(string(out)), nil
}

func r5ArgsMap(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	args := request.GetArguments()
	tool, _ := args["tool"].(string)
	// ruleid: go-mcp-tool-command-injection
	out, _ := exec.Command(tool, "--help").Output()
	return mcp.NewToolResultText(string(out)), nil
}

func r5FixedArgv(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	host := request.GetString("host", "")
	// One argument of a fixed program: no shell parses it.
	// ok: go-mcp-tool-command-injection
	out, _ := exec.CommandContext(ctx, "dig", "+short", host).Output()
	return mcp.NewToolResultText(string(out)), nil
}

func r5Port(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	port := request.GetInt("port", 80)
	// ok: go-mcp-tool-command-injection
	out, _ := exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("ss -ltn sport = :%d", port)).Output()
	return mcp.NewToolResultText(string(out)), nil
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfMcpToolCommandInjectionAllowed = []string{"a", "b"}

const xfMcpToolCommandInjectionPublicHost = "www.example.com"

func xfMcpToolCommandInjectionSink(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", v).Run()
}

func xfMcpToolCommandInjectionToolA(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolCommandInjectionSink(v, ctx)
	return nil, nil
}

func xfMcpToolCommandInjectionIdent(v string) string { return v }

func xfMcpToolCommandInjectionConst(v string) string { return "fixed" }

func xfMcpToolCommandInjectionToolB(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", xfMcpToolCommandInjectionIdent(v)).Run()
	return nil, nil
}

func xfMcpToolCommandInjectionToolC(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// ok: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", xfMcpToolCommandInjectionConst(v)).Run()
	return nil, nil
}

func xfMcpToolCommandInjectionClean(v string, ctx context.Context) {
	if !slices.Contains(xfMcpToolCommandInjectionAllowed, v) {
		return
	}
	// ok: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", v).Run()
}

func xfMcpToolCommandInjectionToolD(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolCommandInjectionClean(v, ctx)
	return nil, nil
}

type xfMcpToolCommandInjectionService struct{}

func (s *xfMcpToolCommandInjectionService) Run(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", v).Run()
}

func (s *xfMcpToolCommandInjectionService) Build(v string) string { return "x" + v }

type xfMcpToolCommandInjectionRunner interface {
	Do(v string, ctx context.Context)
}

type xfMcpToolCommandInjectionImpl struct{}

func (xfMcpToolCommandInjectionImpl) Do(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", v).Run()
}

type xfMcpToolCommandInjectionAPI struct {
	svc    *xfMcpToolCommandInjectionService
	runner xfMcpToolCommandInjectionRunner
	store  xfMcpToolCommandInjectionStore
}

func (a *xfMcpToolCommandInjectionAPI) toolE(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.svc.Run(v, ctx)
	return nil, nil
}

func (a *xfMcpToolCommandInjectionAPI) toolH(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	a.runner.Do(v, ctx)
	return nil, nil
}

func xfMcpToolCommandInjectionInner(v string, ctx context.Context) {
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", v).Run()
}

func xfMcpToolCommandInjectionOuter(v string, ctx context.Context) {
	xfMcpToolCommandInjectionInner(v, ctx)
}

func xfMcpToolCommandInjectionToolF(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	xfMcpToolCommandInjectionOuter(v, ctx)
	return nil, nil
}

func (a *xfMcpToolCommandInjectionAPI) toolI(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(v)
	if err != nil {
		return nil, err
	}
	// ok: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", row.Name).Run()
	return nil, nil
}

func (a *xfMcpToolCommandInjectionAPI) toolJ(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	v := request.GetString("v", "")
	built := a.svc.Build(v)
	// ruleid: go-mcp-tool-command-injection
	exec.CommandContext(ctx, "bash", "-c", built).Run()
	return nil, nil
}
