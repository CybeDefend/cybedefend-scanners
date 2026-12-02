//go:build ignore

// Annotated test file for go-path-traversal. Deliberately vulnerable: do not run.
package sample

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"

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
