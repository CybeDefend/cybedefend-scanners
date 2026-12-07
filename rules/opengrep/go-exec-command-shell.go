//go:build ignore

// Annotated test file for go-exec-command-shell. Deliberately vulnerable: do not run.
package sample

import (
	"context"
	"fmt"
	"os/exec"
	"syscall"
)

const listScript = "ls -l /var/lib/app"

func ping(host string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("sh", "-c", "ping -c 1 "+host).Run()
}

func archive(ctx context.Context, name string) error {
	cmd := fmt.Sprintf("tar czf %s.tgz %s", name, name)
	// ruleid: go-exec-command-shell
	return exec.CommandContext(ctx, "/bin/bash", "-c", cmd).Run()
}

func windows(dir string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("cmd.exe", "/C", "dir "+dir).Run()
}

func pwsh(name string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("powershell", "-Command", "Get-Item "+name).Run()
}

func loginShell(script string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("/usr/bin/bash", "-lc", script).Run()
}

func rawExec(cmd string) error {
	// ruleid: go-exec-command-shell
	return syscall.Exec("/bin/sh", []string{"sh", "-c", cmd}, nil)
}

func pingDirect(host string) error {
	// ok: go-exec-command-shell
	return exec.Command("ping", "-c", "1", host).Run()
}

func constant() error {
	// ok: go-exec-command-shell
	return exec.Command("sh", "-c", "ls -l /tmp").Run()
}

func namedConstant() error {
	// ok: go-exec-command-shell
	return exec.Command("sh", "-c", listScript).Run()
}

func positional(out, dir string) error {
	// The script is constant; the values are positional parameters, never parsed by the shell.
	// ok: go-exec-command-shell
	return exec.Command("sh", "-c", `tar -czf "$1" "$2"`, "sh", out, dir).Run()
}

func notAShell(pattern string) error {
	// ok: go-exec-command-shell
	return exec.Command("grep", "-c", pattern, "/var/log/app.log").Run()
}

func gitConfig(key string) error {
	// ok: go-exec-command-shell
	return exec.Command("git", "-c", key, "status").Run()
}

// exec.Command("sh", "-c", userInput) in a comment is not code.
// ok: go-exec-command-shell
var doc = `exec.Command("sh", "-c", userInput)`

// ---- Adversarial cases ----

func r5NumericScript(sizeBytes int64) error {
	// Only a number is formatted into the constant script.
	// ok: go-exec-command-shell
	return exec.Command("powershell", "-command", fmt.Sprintf("Resize-Disk -Size %d", sizeBytes)).Run()
}

func r5Quoted(path string) ([]byte, error) {
	// ok: go-exec-command-shell
	return exec.Command("bash", "-c", fmt.Sprintf("pdftotext %s -", shellescape.Quote(path))).Output()
}

func r5QuotedHelper(path string) ([]byte, error) {
	// ok: go-exec-command-shell
	return exec.Command("bash", "-c", fmt.Sprintf("wc -l %s", shellEscape(path))).CombinedOutput()
}

func r5PartlyQuoted(path, opts string) ([]byte, error) {
	// ruleid: go-exec-command-shell
	return exec.Command("bash", "-c", fmt.Sprintf("convert %s %s", opts, shellescape.Quote(path))).Output()
}

func r5StringFormat(name string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("sh", "-c", fmt.Sprintf("id %s", name)).Run()
}

func r5Join(args []string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("/bin/sh", "-c", strings.Join(args, " ")).Run()
}

func r5Windows(target string) error {
	// ruleid: go-exec-command-shell
	return exec.Command("cmd", "/c", "start "+target).Start()
}
