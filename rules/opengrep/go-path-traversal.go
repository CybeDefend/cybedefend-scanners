//go:build ignore

// Annotated test file for go-path-traversal. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"context"
	"github.com/aws/aws-lambda-go/events"
	"github.com/gin-gonic/gin"
	"github.com/gofiber/fiber/v2"
	"github.com/kataras/iris/v12"
	"github.com/labstack/echo/v4"
)

const uploadDir = "/srv/uploads"

func download(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("file")
	// ruleid: go-path-traversal
	data, _ := os.ReadFile(filepath.Join(uploadDir, name))
	w.Write(data)
}

func serve(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-path-traversal
	http.ServeFile(w, r, uploadDir+"/"+r.PathValue("name"))
}

func cleanIsNotEnough(w http.ResponseWriter, r *http.Request) {
	// filepath.Clean keeps a leading ../ on a relative path.
	p := filepath.Clean(r.FormValue("p"))
	// ruleid: go-path-traversal
	os.Remove(filepath.Join(uploadDir, p))
}

func upload(w http.ResponseWriter, r *http.Request) {
	_, hdr, err := r.FormFile("doc")
	if err != nil {
		return
	}
	// ruleid: go-path-traversal
	f, _ := os.Create(filepath.Join(uploadDir, hdr.Filename))
	defer f.Close()
}

func ginFile(c *gin.Context) {
	// ruleid: go-path-traversal
	c.File("/srv/static/" + c.Param("path"))
}

func echoAttachment(c echo.Context) error {
	// ruleid: go-path-traversal
	return c.Attachment(filepath.Join("/srv/reports", c.QueryParam("r")), "report.pdf")
}

func fiberSend(c *fiber.Ctx) error {
	// ruleid: go-path-traversal
	return c.SendFile(filepath.Join("/srv/files", c.Params("name")))
}

func writeCookieNamed(w http.ResponseWriter, r *http.Request) {
	ck, err := r.Cookie("theme")
	if err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.WriteFile(filepath.Join("/var/app/themes", ck.Value), []byte("x"), 0o600)
}

func baseOnly(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Query().Get("file"))
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(uploadDir, name))
}

func rootedClean(w http.ResponseWriter, r *http.Request) {
	// Cleaning a rooted path removes every leading ../ before the join.
	// ok: go-path-traversal
	os.Open(filepath.Join(uploadDir, filepath.Clean("/"+r.FormValue("p"))))
}

func isLocalCheck(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if !filepath.IsLocal(name) {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	// ok: go-path-traversal
	os.Open(filepath.Join(uploadDir, name))
}

func prefixCheck(w http.ResponseWriter, r *http.Request) {
	target := filepath.Join(uploadDir, r.FormValue("name"))
	if !strings.HasPrefix(filepath.Clean(target), uploadDir+string(os.PathSeparator)) {
		return
	}
	// ok: go-path-traversal
	os.ReadFile(target)
}

func dotDotCheck(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if strings.Contains(name, "..") {
		return
	}
	// ok: go-path-traversal
	os.Open(path.Join(uploadDir, name))
}

func osRoot(w http.ResponseWriter, r *http.Request) {
	root, _ := os.OpenRoot(uploadDir)
	// os.Root refuses names that leave the directory.
	// ok: go-path-traversal
	root.Open(r.FormValue("name"))
}

func httpDir(w http.ResponseWriter, r *http.Request) {
	// ok: go-path-traversal
	http.FileServer(http.Dir(uploadDir)).ServeHTTP(w, r)
}

func fromConfig(dir string) {
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(dir, "settings.json"))
}

func constantPath(w http.ResponseWriter, r *http.Request) {
	// ok: go-path-traversal
	os.ReadFile("/srv/static/index.html")
}

func serviceBuiltPath(c *Context, w http.ResponseWriter, r *http.Request) {
	// The application service builds the path; the request value is only an id passed to it.
	reportPath, _ := c.App.GenerateReport(r.FormValue("post_id"))
	// ok: go-path-traversal
	os.Open(reportPath)
}

func lambdaFile(ctx context.Context, req events.APIGatewayV2HTTPRequest) (events.APIGatewayV2HTTPResponse, error) {
	// ruleid: go-path-traversal
	data, _ := os.ReadFile(filepath.Join("/srv/files", req.PathParameters["name"]))
	// ok: go-path-traversal
	safe, _ := os.ReadFile(filepath.Join("/srv/files", filepath.Base(req.PathParameters["name"])))
	_, _ = data, safe
	return events.APIGatewayV2HTTPResponse{}, nil
}

func irisDownload(ctx iris.Context) {
	name := ctx.URLParam("file")
	// ruleid: go-path-traversal
	os.Remove(filepath.Join("/var/uploads", name))
	// ok: go-path-traversal
	os.Remove(filepath.Join("/var/uploads", filepath.Base(name)))
}

// ---- Adversarial cases ----

func r5JoinClean(w http.ResponseWriter, r *http.Request) {
	// filepath.Join cleans the result but ".." segments still climb out of the base.
	p := filepath.Join(baseDir, filepath.Clean(r.URL.Query().Get("f")))
	// ruleid: go-path-traversal
	data, _ := os.ReadFile(p)
	w.Write(data)
}

func r5Sprintf(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-path-traversal
	f, _ := os.Open(fmt.Sprintf("%s/%s.json", baseDir, r.FormValue("name")))
	defer f.Close()
}

func r5URLPath(w http.ResponseWriter, r *http.Request) {
	// http.ServeFile rejects a request whose URL path contains a ".." element.
	// ok: go-path-traversal
	http.ServeFile(w, r, "./static"+r.URL.Path)
	p := filepath.Join(siteDir, r.URL.Path)
	// ok: go-path-traversal
	http.ServeFile(w, r, p)
	// A query value is not covered by that check.
	// ruleid: go-path-traversal
	http.ServeFile(w, r, filepath.Join(siteDir, r.URL.Query().Get("file")))
	// Other file APIs have no such check.
	// ruleid: go-path-traversal
	os.ReadFile("./static" + r.URL.Path)
}

func r5StoredUpload(s *r5Uploads, w http.ResponseWriter, r *http.Request) {
	up, err := s.uploads.resume(r.URL.Query().Get("id"))
	if err != nil {
		return
	}
	// The path was generated by the server and read back from its own table.
	// ok: go-path-traversal
	os.Remove(up.path)
}

func r5TrimPrefix(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/files/")
	// ruleid: go-path-traversal
	os.Remove(filepath.Join(baseDir, name))
}

func r5Upload(w http.ResponseWriter, r *http.Request) {
	_, hdr, _ := r.FormFile("file")
	// ruleid: go-path-traversal
	dst, _ := os.Create(filepath.Join(uploadDir, hdr.Filename))
	defer dst.Close()
	// ok: go-path-traversal
	dst2, _ := os.Create(filepath.Join(uploadDir, filepath.Base(hdr.Filename)))
	defer dst2.Close()
}

func r5OsRoot(w http.ResponseWriter, r *http.Request) {
	root, _ := os.OpenRoot(baseDir)
	// os.Root refuses paths that leave the directory.
	// ok: go-path-traversal
	f, _ := root.Open(r.URL.Query().Get("f"))
	defer f.Close()
}

func r5HTTPDir(w http.ResponseWriter, r *http.Request) {
	// http.Dir.Open rejects ".." after cleaning.
	// ok: go-path-traversal
	f, _ := http.Dir(baseDir).Open(r.URL.Query().Get("f"))
	defer f.Close()
}

func r5AbsPrefix(w http.ResponseWriter, r *http.Request) {
	p, _ := filepath.Abs(filepath.Join(baseDir, r.URL.Query().Get("f")))
	if !strings.HasPrefix(p, baseDir+string(os.PathSeparator)) {
		http.Error(w, "forbidden", 403)
		return
	}
	// ok: go-path-traversal
	os.ReadFile(p)
}

func r5RelCheck(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(baseDir, r.URL.Query().Get("f"))
	rel, err := filepath.Rel(baseDir, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		http.Error(w, "forbidden", 403)
		return
	}
	// ok: go-path-traversal
	os.ReadFile(p)
}

func r5IDOnly(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.URL.Query().Get("id"), 10, 64)
	if err != nil {
		return
	}
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(baseDir, fmt.Sprintf("%d.json", id)))
}

func r5HashName(w http.ResponseWriter, r *http.Request) {
	sum := sha256.Sum256([]byte(r.URL.Query().Get("key")))
	// The file name is a hex digest of the request value.
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(cacheDir, hex.EncodeToString(sum[:])))
}

func r5GinSave(c *gin.Context) {
	file, _ := c.FormFile("file")
	// ruleid: go-path-traversal
	c.SaveUploadedFile(file, "./uploads/"+c.PostForm("name"))
	// ruleid: go-path-traversal
	c.File("./public/" + c.Param("filepath"))
}

func r5EchoFile(c echo.Context) error {
	// ruleid: go-path-traversal
	return c.File(filepath.Join("assets", c.Param("name")))
}

func r5FiberSend(c *fiber.Ctx) error {
	// ruleid: go-path-traversal
	return c.SendFile("./files/" + c.Params("name"))
}

// A gRPC method: the request message is client data.
func (s *r5FileServer) ReadDocument(ctx context.Context, req *pb.ReadDocumentRequest) (*pb.ReadDocumentResponse, error) {
	// ruleid: go-path-traversal
	data, err := os.ReadFile(filepath.Join(s.root, req.GetName()))
	if err != nil {
		return nil, err
	}
	// ok: go-path-traversal
	os.ReadFile(filepath.Join(s.root, filepath.Base(req.GetName())))
	return &pb.ReadDocumentResponse{Data: data}, nil
}

// A container-storage (CSI) node service receives its paths from the node agent.
func (d *r5Driver) NodeUnpublishVolume(ctx context.Context, req *csi.NodeUnpublishVolumeRequest) (*csi.NodeUnpublishVolumeResponse, error) {
	// ok: go-path-traversal
	os.Remove(req.GetTargetPath())
	return &csi.NodeUnpublishVolumeResponse{}, nil
}

func (s *r5FileServer) ListDocuments(ctx context.Context, req *pb.ListDocumentsRequest) (*pb.ListDocumentsResponse, error) {
	checkout, err := s.git.NewClient(req.GetRepoUrl())
	if err != nil {
		return nil, err
	}
	names, err := checkout.LsFiles(ctx, req.GetPattern())
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, name := range names {
		// The names come from the listing of the checkout and the root from the server.
		// ok: go-path-traversal
		data, _ := os.ReadFile(filepath.Join(checkout.Root(), name))
		out[name] = data
	}
	return &pb.ListDocumentsResponse{Files: out}, nil
}

func r5ListDir(w http.ResponseWriter, r *http.Request) {
	// Listing a directory named by the request is itself a traversal.
	// ruleid: go-path-traversal
	entries, _ := os.ReadDir(filepath.Join(baseDir, r.URL.Query().Get("dir")))
	_ = entries
}

type pendingUpload struct {
	path string
	done bool
}

type uploadService struct{}

func (s *uploadService) startChunkedUpload(r *http.Request, label string) (string, *pendingUpload, error) {
	f, err := os.CreateTemp("", "chunk-*")
	if err != nil {
		return "", nil, err
	}
	defer f.Close()
	return "id", &pendingUpload{path: f.Name()}, nil
}

func (s *uploadService) lookupByName(name string) (*pendingUpload, error) {
	return &pendingUpload{path: filepath.Join(uploadDir, name)}, nil
}

func (s *uploadService) finish(w http.ResponseWriter, r *http.Request) {
	// the helper receives the request but returns an object whose path it generated
	_, up, err := s.startChunkedUpload(r, r.FormValue("label"))
	if err != nil {
		return
	}
	// ok: go-path-traversal
	os.Remove(up.path)
}

func (s *uploadService) finishByName(w http.ResponseWriter, r *http.Request) {
	// a lookup helper is not a creation helper: the path may come from the request
	up, err := s.lookupByName(r.FormValue("name"))
	if err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Remove(up.path)
}

func spoolBody(w http.ResponseWriter, r *http.Request) {
	// the pattern comes from the request, the generated name does not leave the directory
	f, err := os.CreateTemp(uploadDir, "spool-*"+filepath.Ext(r.FormValue("name")))
	if err != nil {
		return
	}
	// ok: go-path-traversal
	defer os.Remove(f.Name())
	dir, _ := os.MkdirTemp("", "job-"+r.FormValue("job"))
	// ok: go-path-traversal
	defer os.RemoveAll(dir)
	tmp, _ := newTempFile(r.FormValue("kind"))
	// ok: go-path-traversal
	os.Remove(tmp)
}

func spoolNamed(w http.ResponseWriter, r *http.Request) {
	// a fixed temporary directory joined with a request name is still a traversal
	p := filepath.Join(os.TempDir(), r.FormValue("name"))
	// ruleid: go-path-traversal
	os.Remove(p)
	q := tempPathFor(r.FormValue("name"))
	// ruleid: go-path-traversal
	os.Remove(q)
}

// An application's own handler context is not a known request source: what its accessors
// return depends on the application.
func attachmentByName(ctx *appctx.Context) {
	// ok: go-path-traversal
	data, _ := os.ReadFile(filepath.Join(uploadDir, ctx.PathParam("name")))
	ctx.Write(data)
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfPathTraversalAllowed = []string{"a", "b"}

const xfPathTraversalPublicHost = "www.example.com"

func xfPathTraversalSink(v string, w http.ResponseWriter) {
	// ruleid: go-path-traversal
	os.ReadFile(v)
}

func xfPathTraversalHandlerA(w http.ResponseWriter, r *http.Request) {
	xfPathTraversalSink(r.URL.Query().Get("v"), w)
}

func xfPathTraversalIdent(v string) string { return v }

func xfPathTraversalConst(v string) string { return "fixed" }

func xfPathTraversalHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-path-traversal
	os.ReadFile(xfPathTraversalIdent(r.URL.Query().Get("v")))
}

func xfPathTraversalHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-path-traversal
	os.ReadFile(xfPathTraversalConst(r.URL.Query().Get("v")))
}

func xfPathTraversalClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfPathTraversalAllowed, v) {
		return
	}
	// ok: go-path-traversal
	os.ReadFile(v)
}

func xfPathTraversalHandlerD(w http.ResponseWriter, r *http.Request) {
	xfPathTraversalClean(r.URL.Query().Get("v"), w)
}

type xfPathTraversalService struct{}

func (s *xfPathTraversalService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-path-traversal
	os.ReadFile(v)
}

func (s *xfPathTraversalService) Build(v string) string { return "x" + v }

type xfPathTraversalRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfPathTraversalImpl struct{}

func (xfPathTraversalImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-path-traversal
	os.ReadFile(v)
}

type xfPathTraversalAPI struct {
	svc    *xfPathTraversalService
	runner xfPathTraversalRunner
	store  xfPathTraversalStore
}

func (a *xfPathTraversalAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfPathTraversalAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfPathTraversalInner(v string, w http.ResponseWriter) {
	// ruleid: go-path-traversal
	os.ReadFile(v)
}

func xfPathTraversalOuter(v string, w http.ResponseWriter) { xfPathTraversalInner(v, w) }

func xfPathTraversalHandlerF(w http.ResponseWriter, r *http.Request) {
	xfPathTraversalOuter(r.URL.Query().Get("v"), w)
}

func (a *xfPathTraversalAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-path-traversal
	os.ReadFile(row.Name)
}

func (a *xfPathTraversalAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-path-traversal
	os.ReadFile(built)
}

// A helper that reads the request for the handlers.
func xfPathTraversalParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfPathTraversalAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfPathTraversalHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-path-traversal
	os.ReadFile(xfPathTraversalParam(r))
}

func (a *xfPathTraversalAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-path-traversal
	os.ReadFile(v)
}

// A function that returns an *http.Response works on an outgoing request.
func xfPathTraversalForward(r *http.Request) (*http.Response, error) {
	// ok: go-path-traversal
	os.ReadFile(r.URL.Query().Get("v"))
	return nil, nil
}

// The request context an application wraps around the request (macaron,
// flamego, a Git forge's *context.Context).
func xfPathAppContext(c *context.Context) {
	// ruleid: go-path-traversal
	os.ReadFile(filepath.Join("/srv/data", c.Query("ref")))
	// ruleid: go-path-traversal
	os.ReadFile(filepath.Join("/srv/data", c.Params(":name")))
	// ruleid: go-path-traversal
	os.ReadFile(filepath.Join("/srv/data", c.Req.URL.Query().Get("x")))
	// What the middleware loaded for the route is not the request value.
	// ok: go-path-traversal
	os.ReadFile(filepath.Join("/srv/data", c.Repo.Name))
}

// The standard library's context carries no request value.
func xfPathStdContext(ctx context.Context, name string) {
	// ok: go-path-traversal
	os.ReadFile(filepath.Join("/srv/data", name))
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
	// ruleid: go-path-traversal
	os.Remove(in.Name)
}

func p2BindHelper(c *gin.Context) {
	var in p2Form
	if err := helper.CheckBindAndValidate(&in, c); err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Remove(in.Name)
}

func p2DecodeHelper(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := decodeJSON(w, r, &in); err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Remove(in.Name)
}

func p2DecodeBody(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := render.DecodeJSON(r.Body, &in); err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Remove(in.Name)
}

// a helper that loads a record for the handler is not a binder
func p2LoadHelper(c *gin.Context) {
	var rec p2Form
	if err := records.LoadInto(c, &rec); err != nil {
		return
	}
	// ok: go-path-traversal
	os.Remove(rec.Name)
}

func p2ForgeForm(ctx *context.Context, f form.NewRepo) {
	// ruleid: go-path-traversal
	os.Remove(f.Name)
}

// a service handed to the handler by the injector is not a form
func p2ForgeService(ctx *context.Context, st store.Repos) {
	// ok: go-path-traversal
	os.Remove(st.Name)
}

func (s *p2Server) p2Connect(ctx context.Context, req *connect.Request[pb.ReadRequest]) (*connect.Response[pb.ReadResponse], error) {
	// ruleid: go-path-traversal
	os.Remove(req.Msg.Name)
	return nil, nil
}

func (s *p2Server) p2Stream(stream pb.Files_UploadServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	// ruleid: go-path-traversal
	os.Remove(msg.Name)
	return nil
}

func p2Hertz(ctx context.Context, c *app.RequestContext) {
	// ruleid: go-path-traversal
	os.Remove(c.Query("name"))
}

func p2Websocket(conn *websocket.Conn) {
	_, msg, err := conn.ReadMessage()
	if err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Remove(string(msg))
}

// Pass 2: a helper that reads the request under another name than r.
func p2Paging(req *http.Request) (int, string) {
	q := req.URL.Query()
	return 0, q.Get("order")
}

func p2PagingUse(w http.ResponseWriter, r *http.Request) {
	_, name := p2Paging(r)
	// ruleid: go-path-traversal
	os.Remove(name)
}

// an outgoing request being built is not read as an incoming one
func p2Outgoing(req *http.Request) string {
	// ok: go-path-traversal
	os.Remove(req.URL.Host)
	return req.Header.Get("X-Trace")
}

// Engine limit: named results returned by a bare "return" are not followed
// back into the caller.
func p2Named(req *http.Request) (page int, name string) {
	q := req.URL.Query()
	name = q.Get("name")
	return
}

func p2NamedUse(w http.ResponseWriter, r *http.Request) {
	_, name := p2Named(r)
	// todoruleid: go-path-traversal
	os.Remove(name)
}

// Pass 2: request data returned by a helper named after it, and the
// arguments of a gqlgen resolver.
func p2JSONArg(c *gin.Context) (arg map[string]any, ok bool) {
	arg = map[string]any{}
	if err := c.ShouldBindJSON(&arg); err != nil {
		return
	}
	ok = true
	return
}

func p2RequestID(c *gin.Context) string { return c.GetString("rid") }

func p2UseJSONArg(c *gin.Context) {
	arg, _ := p2JSONArg(c)
	name := arg["name"].(string)
	// todoruleid: go-path-traversal
	os.Remove(name)
	id := p2RequestID(c)
	// ok: go-path-traversal
	os.Remove(id)
}

func p2UseNamedHelper(c *gin.Context) {
	arg, _ := util.JsonArg(c)
	name := arg["name"].(string)
	// ruleid: go-path-traversal
	os.Remove(name)
}

type queryResolver struct{}

type p2DNSResolver struct{}

type p2Filter struct{ Sort string }

func (r *queryResolver) FindFiles(ctx context.Context, filter *p2Filter) error {
	// ruleid: go-path-traversal
	os.Remove(filter.Sort)
	return nil
}

func (r *p2DNSResolver) Resolve(ctx context.Context, filter *p2Filter) error {
	// ok: go-path-traversal
	os.Remove(filter.Sort)
	return nil
}

// Pass 2: what a replacement callback returns ends up in the result.
func p2FillTemplate(tpl, name string) string {
	return p2KeyPattern.ReplaceAllStringFunc(tpl, func(key string) string {
		if key == "{filename}" {
			return name
		}
		return key
	})
}

func p2Template(c *gin.Context) {
	// Opengrep 2.2 no longer passes on a request value the callback returns
	// as it reads it; the same value read first into a variable is followed.
	target := p2KeyPattern.ReplaceAllStringFunc("assets/{filename}", func(key string) string {
		return c.Query("name")
	})
	// todoruleid: go-path-traversal
	os.Create(target)
	name := c.Query("name")
	named := p2KeyPattern.ReplaceAllStringFunc("assets/{filename}", func(key string) string {
		return name
	})
	// ruleid: go-path-traversal
	os.Create(named)
	fixed := p2KeyPattern.ReplaceAllStringFunc("assets/{filename}", func(key string) string {
		return "report"
	})
	// ok: go-path-traversal
	os.Create(fixed)
}

// Pass 2: a validation helper used as a guard.
func p2Guard(c *gin.Context) {
	name := c.Query("name")
	if !validateFilename(name) {
		return
	}
	// ok: go-path-traversal
	os.Create(name)
	other := c.Query("other")
	if err := checkPath(uploadDir, other); err != nil {
		return
	}
	// ok: go-path-traversal
	os.Create(other)
	third := c.Query("third")
	if !hasQuota(third) {
		return
	}
	// ruleid: go-path-traversal
	os.Create(third)
}

// Pass 2: the extension of an uploaded name holds no separator.
func p2Extension(c *gin.Context) {
	ext := strings.ToLower(filepath.Ext(c.Query("name")))
	// ok: go-path-traversal
	os.Create(filepath.Join(uploadDir, "avatar"+ext))
	// ruleid: go-path-traversal
	os.Create(filepath.Join(uploadDir, c.Query("name")))
}

// Pass 2, engine limit: a containment check made inside a helper does not
// clean the path the helper returns.
func p2LocalPath(root, name string) (string, bool) {
	p := filepath.Join(root, name)
	rel, err := filepath.Rel(root, p)
	if err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return "", false
	}
	return p, true
}

func p2ServeLocal(c *gin.Context) {
	p, ok := p2LocalPath(uploadDir, c.Param("filepath"))
	if !ok {
		return
	}
	// todook: go-path-traversal
	os.Open(p)
}

// Pass 3: a service call with three results returns a path of the application.
func p3Report(w http.ResponseWriter, r *http.Request) {
	comment := r.FormValue("comment")
	reportPath, omitted, err := app.GenerateReport(r.Context(), comment)
	if err != nil || omitted > 0 {
		return
	}
	// ok: go-path-traversal
	os.Open(reportPath)
	// ruleid: go-path-traversal
	os.Open(comment)
}

// Pass 3: a confinement helper used as a guard, before or after the path is built.
func p3GuardDiscarded(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if _, err := sanitizePath("/data", name); err != nil {
		return
	}
	// ok: go-path-traversal
	os.Open(filepath.Join("/data", name))
}

func p3GuardAfter(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	final := filepath.Join("/data", name)
	if err := validateName(name); err != nil {
		http.Error(w, "bad name", http.StatusBadRequest)
		return
	}
	// ok: go-path-traversal
	os.Open(final)
}

func p3NoGuard(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	final := filepath.Join("/data", name)
	if err := logAccess(name); err != nil {
		return
	}
	// ruleid: go-path-traversal
	os.Open(final)
}

// Pass 3: a deny-list check used as a guard.
func p3Export(c *gin.Context) {
	fullPath := filepath.Join("/export", c.Param("path"))
	if util.IsSensitivePath(fullPath) {
		c.Status(http.StatusForbidden)
		return
	}
	// ok: go-path-traversal
	c.File(fullPath)
}

func p3ExportLogged(c *gin.Context) {
	fullPath := filepath.Join("/export", c.Param("path"))
	if util.IsVerbose() {
		log.Println(fullPath)
	}
	// ruleid: go-path-traversal
	c.File(fullPath)
}

func p3GuardOr(c *gin.Context) {
	name := c.Query("name")
	if name == "" || !isValidFilename(name) {
		c.Status(http.StatusBadRequest)
		return
	}
	// ok: go-path-traversal
	c.File(filepath.Join("/srv/files", name))
}

// Pass 3: a temporary directory named after a request value.
func p3TempRepo(c *gin.Context) {
	name := c.Param("repo")
	tmpDir, err := os.MkdirTemp("", "gitea-"+name)
	if err != nil {
		return
	}
	// ok: go-path-traversal
	os.WriteFile(filepath.Join(tmpDir, "README.md"), []byte("x"), 0o644)
	// ruleid: go-path-traversal
	os.WriteFile(filepath.Join("/srv/repos", name, "README.md"), []byte("x"), 0o644)
}

// Pass 4: a prefix test on the raw URL path routes the request; it does not
// check the path built afterwards.
func p4ServeExport(c *gin.Context) {
	if strings.HasPrefix(c.Request.URL.Path, "/export/temp/") {
		c.Status(http.StatusNotFound)
		return
	}
	name := strings.TrimPrefix(c.Request.URL.Path, "/export/")
	fullPath := filepath.Join(baseDir, name)
	// ruleid: go-path-traversal
	c.File(fullPath)
}

func p4ServeExportChecked(c *gin.Context) {
	name := strings.TrimPrefix(c.Request.URL.Path, "/export/")
	fullPath := filepath.Join(baseDir, name)
	if !strings.HasPrefix(filepath.Clean(fullPath), baseDir+string(os.PathSeparator)) {
		c.Status(http.StatusForbidden)
		return
	}
	// ok: go-path-traversal
	c.File(fullPath)
}

// Pass 4: the handler of a test helper kept outside a _test.go file.
func p4NewMockServer(t *testing.T, fixtureDir string) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ok: go-path-traversal
		data, _ := os.ReadFile(filepath.Join(fixtureDir, r.URL.Path))
		w.Write(data)
	})
}

func p4NewFileServer(fixtureDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// ruleid: go-path-traversal
		data, _ := os.ReadFile(filepath.Join(fixtureDir, r.URL.Path))
		w.Write(data)
	})
}

// Pass 4: the prefix test made on the absolute form of the name.
func p4RestoreEntry(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean(r.FormValue("entry"))
	absName, _ := filepath.Abs(name)
	if name != "sys.db" && !strings.HasPrefix(absName, baseDir+string(os.PathSeparator)) {
		http.Error(w, "invalid entry", http.StatusBadRequest)
		return
	}
	// ok: go-path-traversal
	os.MkdirAll(filepath.Dir(name), 0o755)
}

func p4RestoreEntryOther(w http.ResponseWriter, r *http.Request) {
	name := filepath.Clean(r.FormValue("entry"))
	absBase, _ := filepath.Abs(baseDir)
	if !strings.HasPrefix(absBase, "/srv/") {
		http.Error(w, "invalid base", http.StatusBadRequest)
		return
	}
	// ruleid: go-path-traversal
	os.MkdirAll(filepath.Dir(name), 0o755)
}
