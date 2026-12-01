//go:build ignore

// Annotated test file for go-exec-command-injection. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/gin-gonic/gin"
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
