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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfExecCommandInjectionAllowed = []string{"a", "b"}

const xfExecCommandInjectionPublicHost = "www.example.com"

func xfExecCommandInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

func xfExecCommandInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfExecCommandInjectionSink(r.URL.Query().Get("v"), w)
}

func xfExecCommandInjectionIdent(v string) string { return v }

func xfExecCommandInjectionConst(v string) string { return "fixed" }

func xfExecCommandInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-exec-command-injection
	exec.Command(xfExecCommandInjectionIdent(r.URL.Query().Get("v")), "--version").Run()
}

func xfExecCommandInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-exec-command-injection
	exec.Command(xfExecCommandInjectionConst(r.URL.Query().Get("v")), "--version").Run()
}

func xfExecCommandInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfExecCommandInjectionAllowed, v) {
		return
	}
	// ok: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

func xfExecCommandInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfExecCommandInjectionClean(r.URL.Query().Get("v"), w)
}

type xfExecCommandInjectionService struct{}

func (s *xfExecCommandInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

func (s *xfExecCommandInjectionService) Build(v string) string { return "x" + v }

type xfExecCommandInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfExecCommandInjectionImpl struct{}

func (xfExecCommandInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

type xfExecCommandInjectionAPI struct {
	svc    *xfExecCommandInjectionService
	runner xfExecCommandInjectionRunner
	store  xfExecCommandInjectionStore
}

func (a *xfExecCommandInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfExecCommandInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfExecCommandInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

func xfExecCommandInjectionOuter(v string, w http.ResponseWriter) { xfExecCommandInjectionInner(v, w) }

func xfExecCommandInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfExecCommandInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfExecCommandInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-exec-command-injection
	exec.Command(row.Name, "--version").Run()
}

func (a *xfExecCommandInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-exec-command-injection
	exec.Command(built, "--version").Run()
}

// A helper that reads the request for the handlers.
func xfExecCommandInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfExecCommandInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfExecCommandInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-exec-command-injection
	exec.Command(xfExecCommandInjectionParam(r), "--version").Run()
}

func (a *xfExecCommandInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-exec-command-injection
	exec.Command(v, "--version").Run()
}

// A function that returns an *http.Response works on an outgoing request.
func xfExecCommandInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-exec-command-injection
	exec.Command(r.URL.Query().Get("v"), "--version").Run()
	return nil, nil
}

// Pass 2: binders given a pointer, binding helpers of the application, the
// form a Git forge binds into the handler, connect-go, streaming RPCs, hertz
// and websocket messages.
type p2Form struct {
	Name string `json:"name"`
}

type p2Server struct{}

func p2BindPointer(c *gin.Context) {
	in := new(p2Form)
	if err := c.ShouldBindJSON(in); err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(in.Name).Run()
}

func p2BindHelper(c *gin.Context) {
	var in p2Form
	if err := helper.CheckBindAndValidate(&in, c); err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(in.Name).Run()
}

func p2DecodeHelper(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := decodeJSON(w, r, &in); err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(in.Name).Run()
}

func p2DecodeBody(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := render.DecodeJSON(r.Body, &in); err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(in.Name).Run()
}

// a helper that loads a record for the handler is not a binder
func p2LoadHelper(c *gin.Context) {
	var rec p2Form
	if err := records.LoadInto(c, &rec); err != nil {
		return
	}
	// ok: go-exec-command-injection
	exec.Command(rec.Name).Run()
}

func p2ForgeForm(ctx *context.Context, f form.NewRepo) {
	// ruleid: go-exec-command-injection
	exec.Command(f.Name).Run()
}

// a service handed to the handler by the injector is not a form
func p2ForgeService(ctx *context.Context, st store.Repos) {
	// ok: go-exec-command-injection
	exec.Command(st.Name).Run()
}

func (s *p2Server) p2Connect(ctx context.Context, req *connect.Request[pb.ReadRequest]) (*connect.Response[pb.ReadResponse], error) {
	// ruleid: go-exec-command-injection
	exec.Command(req.Msg.Name).Run()
	return nil, nil
}

func (s *p2Server) p2Stream(stream pb.Files_UploadServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	// ruleid: go-exec-command-injection
	exec.Command(msg.Name).Run()
	return nil
}

func p2Hertz(ctx context.Context, c *app.RequestContext) {
	// ruleid: go-exec-command-injection
	exec.Command(c.Query("name")).Run()
}

func p2Websocket(conn *websocket.Conn) {
	_, msg, err := conn.ReadMessage()
	if err != nil {
		return
	}
	// ruleid: go-exec-command-injection
	exec.Command(string(msg)).Run()
}
