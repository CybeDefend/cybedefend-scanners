//go:build ignore

// Annotated test file for go-argument-injection. Deliberately vulnerable: do not run.
package sample

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/labstack/echo/v4"
)

var revisionRe = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

func cloneRepo(w http.ResponseWriter, r *http.Request) {
	repo := r.FormValue("repo")
	// ruleid: go-argument-injection
	exec.Command("git", "clone", repo, "/srv/work/checkout").Run()
}

func listRemote(w http.ResponseWriter, r *http.Request) {
	repo := r.URL.Query().Get("repo")
	// ruleid: go-argument-injection
	out, _ := exec.CommandContext(r.Context(), "git", "ls-remote", repo).Output()
	w.Write(out)
}

func cloneQuiet(w http.ResponseWriter, r *http.Request) {
	// an option that takes no value does not protect the next argument
	// ruleid: go-argument-injection
	exec.Command("/usr/bin/git", "clone", "--quiet", "--depth=1", r.FormValue("repo")).Run()
}

func remoteShell(c *gin.Context) {
	host := c.Query("host")
	// ruleid: go-argument-injection
	exec.Command("ssh", host, "uptime").Run()
}

func fetchPage(c echo.Context) error {
	target := c.QueryParam("url")
	// ruleid: go-argument-injection
	out, err := exec.Command("curl", "-fsSL", target).Output()
	if err != nil {
		return err
	}
	return c.Blob(200, "text/plain", out)
}

func unpack(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("archive")
	// the archive name is not an option here, but tar opens a name with a colon over a remote shell
	// ruleid: go-argument-injection
	exec.Command("tar", "-xf", name, "-C", "/srv/work").Run()
}

func sliceArgs(w http.ResponseWriter, r *http.Request) {
	args := []string{"clone", "--mirror"}
	args = append(args, r.FormValue("repo"))
	// ruleid: go-argument-injection
	exec.Command("git", args...).Run()
}

func sliceLiteral(w http.ResponseWriter, r *http.Request) {
	args := []string{"-avz", r.FormValue("src"), "/srv/mirror/"}
	// ruleid: go-argument-injection
	exec.CommandContext(r.Context(), "rsync", args...).Run()
}

func markerAfterValue(w http.ResponseWriter, r *http.Request) {
	// the marker comes too late for the first value
	// ruleid: go-argument-injection
	exec.Command("git", "log", r.FormValue("rev"), "--", "README.md").Run()
}

func chosenOption(w http.ResponseWriter, r *http.Request) {
	// a dash prefix hands the choice of the option to the sender
	// ruleid: go-argument-injection
	exec.Command("find", "/srv/data", "-"+r.FormValue("test"), "x").Run()
}

func cloneMarked(w http.ResponseWriter, r *http.Request) {
	repo := r.FormValue("repo")
	// ok: go-argument-injection
	exec.Command("git", "clone", "--", repo, "/srv/work/checkout").Run()
}

func listRemoteMarked(w http.ResponseWriter, r *http.Request) {
	// ok: go-argument-injection
	exec.Command("git", "ls-remote", "--end-of-options", r.FormValue("repo")).Run()
}

func branchAttached(w http.ResponseWriter, r *http.Request) {
	branch := r.FormValue("branch")
	// ok: go-argument-injection
	exec.Command("git", "-C", "/srv/work/checkout", "checkout", "--detach", "refs/heads/"+branch).Run()
	// ok: go-argument-injection
	exec.Command("git", "clone", "--branch="+branch, "https://git.example.org/app.git").Run()
	// ok: go-argument-injection
	exec.Command("git", "fetch", "origin", fmt.Sprintf("refs/pull/%s/head", branch)).Run()
}

func optionValue(w http.ResponseWriter, r *http.Request) {
	// the argument right after an option that takes a value is that value
	// ok: go-argument-injection
	exec.Command("git", "commit", "-m", r.FormValue("message")).Run()
	// ok: go-argument-injection
	exec.Command("curl", "-s", "-o", "/tmp/out", "-H", r.Header.Get("X-Trace"), "https://api.example.org/").Run()
	// ok: go-argument-injection
	exec.Command("ssh", "-p", r.FormValue("port"), "backup.example.org", "uptime").Run()
}

func schemePrefixed(c *gin.Context) {
	// ok: go-argument-injection
	exec.Command("curl", "-fsSL", "https://"+c.Query("host")+"/health").Run()
}

func dashRejected(w http.ResponseWriter, r *http.Request) {
	repo := r.FormValue("repo")
	if strings.HasPrefix(repo, "-") {
		http.Error(w, "bad repository", http.StatusBadRequest)
		return
	}
	// ok: go-argument-injection
	exec.Command("git", "ls-remote", repo).Run()
}

func revisionChecked(w http.ResponseWriter, r *http.Request) {
	rev := r.FormValue("rev")
	if !revisionRe.MatchString(rev) {
		http.Error(w, "bad revision", http.StatusBadRequest)
		return
	}
	// ok: go-argument-injection
	exec.Command("git", "show", rev).Run()
}

func urlChecked(w http.ResponseWriter, r *http.Request) {
	raw := r.FormValue("url")
	u, err := url.Parse(raw)
	if err != nil {
		return
	}
	if u.Scheme != "https" {
		return
	}
	// ok: go-argument-injection
	exec.Command("git", "clone", raw).Run()
	// ok: go-argument-injection
	exec.Command("wget", u.String()).Run()
}

func hostChecked(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if net.ParseIP(host) == nil {
		return
	}
	// ok: go-argument-injection
	exec.Command("ssh", host, "uptime").Run()
}

func numeric(w http.ResponseWriter, r *http.Request) {
	n, _ := strconv.Atoi(r.FormValue("n"))
	// ok: go-argument-injection
	exec.Command("git", "log", strconv.Itoa(n)).Run()
}

func localPath(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	// ok: go-argument-injection
	exec.Command("tar", "-xf", filepath.Join("/srv/uploads", filepath.Base(name))).Run()
	// ok: go-argument-injection
	exec.Command("zip", "-r", "/srv/out.zip", "./"+name).Run()
}

func sliceMarked(w http.ResponseWriter, r *http.Request) {
	args := []string{"clone", "--mirror", "--", r.FormValue("repo")}
	// ok: go-argument-injection
	exec.Command("git", args...).Run()
	more := []string{"ls-remote"}
	more = append(more, "--")
	more = append(more, r.FormValue("repo"))
	// ok: go-argument-injection
	exec.Command("git", more...).Run()
}

func sliceOptionValue(w http.ResponseWriter, r *http.Request) {
	args := []string{"clone", "--depth", "1"}
	args = append(args, "--branch", r.FormValue("branch"))
	args = append(args, "https://git.example.org/app.git")
	// ok: go-argument-injection
	exec.Command("git", args...).Run()
}

func otherProgram(w http.ResponseWriter, r *http.Request) {
	// a program outside the named set is not covered by this rule
	// ok: go-argument-injection
	exec.Command("figlet", r.FormValue("text")).Run()
}

type runner struct{}

func (runner) Command(name string, args ...string) error { return nil }

func lookAlike(w http.ResponseWriter, r *http.Request) {
	var run runner
	// not os/exec: a method of the same name on an unrelated object
	// ok: go-argument-injection
	run.Command("git", "clone", r.FormValue("repo"))
}

func notFromRequest(ctx context.Context, repo string) {
	// ok: go-argument-injection
	exec.CommandContext(ctx, "git", "clone", repo).Run()
}

func mirrorFromForm(ctx *webctx.Context) {
	// a handler context of another package name is not a known request source
	// ok: go-argument-injection
	exec.Command("git", "clone", ctx.FormString("remote")).Run()
}

func thumbnail(w http.ResponseWriter, r *http.Request) {
	in := r.FormValue("input")
	// the output name is a positional argument of its own
	// ruleid: go-argument-injection
	exec.Command("ffmpeg", "-i", "/srv/media/source.mp4", "-frames:v", "1", r.FormValue("out")).Run()
	// the value of a single-dash word option is read as that value
	// ok: go-argument-injection
	exec.Command("ffmpeg", "-ss", r.FormValue("at"), "-i", in, "-frames:v", "1", "/srv/media/out.jpg").Run()
	// ok: go-argument-injection
	exec.Command("find", "/srv/media", "-name", r.FormValue("pattern")).Run()
	// ruleid: go-argument-injection
	exec.Command("find", r.FormValue("dir"), "-type", "f").Run()
}

func interpreterScript(w http.ResponseWriter, r *http.Request) {
	// arguments after a script name go to the script, not to the interpreter
	// ok: go-argument-injection
	exec.Command("python3", "/opt/tools/report.py", r.FormValue("name")).Run()
}

const mediaRoot = "/srv/media"

func underDirectory(w http.ResponseWriter, r *http.Request, workDir string, apiBase string) {
	name := r.FormValue("name")
	// a path joined under a directory does not start with the request value
	// ok: go-argument-injection
	exec.Command("unzip", filepath.Join(workDir, name)).Run()
	// ok: go-argument-injection
	exec.Command("ffprobe", workDir+"/"+name+".mp4").Run()
	// ok: go-argument-injection
	exec.Command("curl", "http://localhost:"+r.FormValue("port")+"/status/"+name).Run()
	// ok: go-argument-injection
	exec.Command("curl", apiBase+"/v1/items/"+name).Run()
	// ok: go-argument-injection
	exec.Command("wget", fmt.Sprintf("%s/files/%s", apiBase, name)).Run()
	// ok: go-argument-injection
	exec.Command("unzip", workDir+name+".zip").Run()
}

func leadingValue(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	// the request value comes first: a slash after it changes nothing
	// ruleid: go-argument-injection
	exec.Command("curl", host+"/health").Run()
	// ruleid: go-argument-injection
	exec.Command("curl", host+":"+r.FormValue("port")).Run()
	// ruleid: go-argument-injection
	exec.Command("unzip", filepath.Join(r.FormValue("dir"), "archive.zip")).Run()
}

func formatOption(w http.ResponseWriter, r *http.Request) {
	// a lone -f takes a value with most of these tools
	// ok: go-argument-injection
	exec.Command("yt-dlp", "-f", r.FormValue("format"), "-o", "/srv/media/out.mp4", "https://video.example.org/watch?v=1").Run()
	// ok: go-argument-injection
	exec.Command("ffmpeg", "-i", "/srv/media/in.png", mediaRoot+"/images/"+"it"+r.FormValue("it")+"oc"+r.FormValue("oc")+"os"+r.FormValue("os")+".jpg").Run()
}

func fixedService(w http.ResponseWriter, r *http.Request) {
	service := r.URL.Query().Get("service")
	if !(service == "git-upload-pack" || service == "git-receive-pack") {
		http.Error(w, "unknown service", http.StatusBadRequest)
		return
	}
	// ok: go-argument-injection
	exec.Command("git", strings.TrimPrefix(service, "git-"), "--stateless-rpc", "/srv/git/app.git").Run()
}

func emptyCheckOnly(w http.ResponseWriter, r *http.Request) {
	ref := r.URL.Query().Get("ref")
	if ref == "" {
		http.Error(w, "ref is required", http.StatusBadRequest)
		return
	}
	// an emptiness check validates nothing
	// ruleid: go-argument-injection
	exec.Command("git", "checkout", ref).Run()
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfArgumentInjectionAllowed = []string{"a", "b"}

const xfArgumentInjectionPublicHost = "www.example.com"

func xfArgumentInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

func xfArgumentInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfArgumentInjectionSink(r.URL.Query().Get("v"), w)
}

func xfArgumentInjectionIdent(v string) string { return v }

func xfArgumentInjectionConst(v string) string { return "fixed" }

func xfArgumentInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", xfArgumentInjectionIdent(r.URL.Query().Get("v")), "/srv/work/checkout").Run()
}

func xfArgumentInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-argument-injection
	exec.Command("git", "clone", xfArgumentInjectionConst(r.URL.Query().Get("v")), "/srv/work/checkout").Run()
}

func xfArgumentInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfArgumentInjectionAllowed, v) {
		return
	}
	// ok: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

func xfArgumentInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfArgumentInjectionClean(r.URL.Query().Get("v"), w)
}

type xfArgumentInjectionService struct{}

func (s *xfArgumentInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

func (s *xfArgumentInjectionService) Build(v string) string { return strings.TrimSpace(v) }

type xfArgumentInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfArgumentInjectionImpl struct{}

func (xfArgumentInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

type xfArgumentInjectionAPI struct {
	svc    *xfArgumentInjectionService
	runner xfArgumentInjectionRunner
	store  xfArgumentInjectionStore
}

func (a *xfArgumentInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfArgumentInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfArgumentInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

func xfArgumentInjectionOuter(v string, w http.ResponseWriter) { xfArgumentInjectionInner(v, w) }

func xfArgumentInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfArgumentInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfArgumentInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-argument-injection
	exec.Command("git", "clone", row.Name, "/srv/work/checkout").Run()
}

func (a *xfArgumentInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-argument-injection
	exec.Command("git", "clone", built, "/srv/work/checkout").Run()
}

// A helper that reads the request for the handlers.
func xfArgumentInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfArgumentInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfArgumentInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-argument-injection
	exec.Command("git", "clone", xfArgumentInjectionParam(r), "/srv/work/checkout").Run()
}

func (a *xfArgumentInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-argument-injection
	exec.Command("git", "clone", v, "/srv/work/checkout").Run()
}

// A function that returns an *http.Response works on an outgoing request.
func xfArgumentInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-argument-injection
	exec.Command("git", "clone", r.URL.Query().Get("v"), "/srv/work/checkout").Run()
	return nil, nil
}
