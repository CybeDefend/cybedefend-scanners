//go:build ignore

// Annotated test file for go-exec-command-injection. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"context"
	"github.com/aws/aws-lambda-go/events"
	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
)

func runTool(w http.ResponseWriter, r *http.Request) {
	tool := r.URL.Query().Get("tool")
	// ruleid: go-exec-command-injection
	exec.Command(tool, "--version").Run()
}

func runCtx(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-exec-command-injection
	exec.CommandContext(r.Context(), r.FormValue("bin")).Run()
}

func startProc(w http.ResponseWriter, r *http.Request) {
	prog := "/opt/tools/" + r.PathValue("name")
	// ruleid: go-exec-command-injection
	os.StartProcess(prog, []string{prog}, &os.ProcAttr{})
}

func ginRun(c *gin.Context) {
	// ruleid: go-exec-command-injection
	exec.Command(c.Query("cmd")).Run()
}

func argOnly(w http.ResponseWriter, r *http.Request) {
	// The program is fixed; the request value is one argument (no shell).
	// ok: go-exec-command-injection
	exec.Command("convert", r.FormValue("file"), "out.png").Run()
}

func allowlisted(w http.ResponseWriter, r *http.Request) {
	tools := map[string]string{"zip": "/usr/bin/zip", "tar": "/usr/bin/tar"}
	path, ok := tools["zip"]
	if !ok {
		return
	}
	// ok: go-exec-command-injection
	exec.Command(path, "-v").Run()
}

func baseName(w http.ResponseWriter, r *http.Request) {
	// ok: go-exec-command-injection
	exec.Command(filepath.Join("/opt/tools", filepath.Base(r.FormValue("name")))).Run()
}

func fromConfig(bin string) {
	// ok: go-exec-command-injection
	exec.Command(bin, "--help").Run()
}

func lambdaRun(ctx context.Context, req events.APIGatewayProxyRequest) (events.APIGatewayProxyResponse, error) {
	tool := req.QueryStringParameters["tool"]
	// ruleid: go-exec-command-injection
	exec.Command(tool, "--help").Run()
	// ok: go-exec-command-injection
	exec.Command("convert", "--", req.PathParameters["file"]).Run()
	return events.APIGatewayProxyResponse{}, nil
}

func fiberRun(c *fiber.Ctx) error {
	// ruleid: go-exec-command-injection
	return exec.CommandContext(c.Context(), c.Query("bin")).Run()
}

// ---- Adversarial cases ----

func r5Alias(w http.ResponseWriter, r *http.Request) {
	tool := r.URL.Query().Get("tool")
	// ruleid: go-exec-command-injection
	cmd := exec.Command(tool)
	_ = cmd.Run()
}

func r5LookPath(w http.ResponseWriter, r *http.Request) {
	bin, err := exec.LookPath(r.FormValue("bin"))
	if err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(bin, "--version").Run()
}

func r5CmdStruct(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-exec-command-injection
	c := &exec.Cmd{Path: r.FormValue("path"), Args: []string{"x"}}
	_ = c.Run()
}

func r5ShellScript(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// The shell forms are reported by go-exec-command-shell; this rule follows the program name only.
	// ok: go-exec-command-injection
	exec.Command("sh", "-c", "ping -c 1 "+host).Run()
	// ok: go-exec-command-injection
	exec.CommandContext(r.Context(), "/bin/bash", "-c", fmt.Sprintf("nslookup %s", host)).Run()
	// A fixed program with the value as one argument: no shell parses it.
	// ok: go-exec-command-injection
	exec.Command("ping", "-c", "1", host).Run()
}

func r5AllowedTool(w http.ResponseWriter, r *http.Request) {
	tool := r.URL.Query().Get("tool")
	if !slices.Contains(allowedTools, tool) {
		http.Error(w, "bad tool", 400)
		return
	}
	// ok: go-exec-command-injection
	exec.Command(tool).Run()
}

func r5SwitchTool(w http.ResponseWriter, r *http.Request) {
	var bin string
	switch r.URL.Query().Get("fmt") {
	case "png":
		bin = "pngcrush"
	default:
		bin = "jpegoptim"
	}
	// ok: go-exec-command-injection
	exec.Command(bin, "in").Run()
}

func r5FromConfig(cfg *Config) {
	// ok: go-exec-command-injection
	exec.Command(cfg.GitPath, "status").Run()
}
