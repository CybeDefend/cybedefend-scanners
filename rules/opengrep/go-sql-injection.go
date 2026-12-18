//go:build ignore

// Annotated test file for go-sql-injection. Deliberately vulnerable: do not run.
package sample

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/astaxie/beego"
	"github.com/aws/aws-lambda-go/events"
	"github.com/gin-gonic/gin"
	"github.com/go-chi/chi/v5"
	"github.com/gofiber/fiber/v2"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
	"github.com/kataras/iris/v12"
	"github.com/labstack/echo/v4"
	"github.com/lib/pq"
	"gorm.io/gorm"
)

var db *sql.DB
var gdb *gorm.DB

func byName(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// ruleid: go-sql-injection
	rows, _ := db.Query("SELECT * FROM users WHERE name = '" + name + "'")
	_ = rows
}

func byID(w http.ResponseWriter, r *http.Request) {
	q := fmt.Sprintf("DELETE FROM posts WHERE id = %s", r.FormValue("id"))
	// ruleid: go-sql-injection
	db.ExecContext(r.Context(), q)
}

func byVar(w http.ResponseWriter, r *http.Request) {
	id := mux.Vars(r)["id"]
	// ruleid: go-sql-injection
	db.QueryRow("SELECT email FROM users WHERE id = " + id)
}

func byHeader(w http.ResponseWriter, r *http.Request) {
	var b strings.Builder
	b.WriteString("SELECT * FROM t WHERE tenant = '")
	b.WriteString(r.Header.Get("X-Tenant"))
	b.WriteString("'")
	// ruleid: go-sql-injection
	db.Query(b.String())
}

type filter struct{ Sort string }

func jsonBody(w http.ResponseWriter, r *http.Request) {
	var f filter
	json.NewDecoder(r.Body).Decode(&f)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM items ORDER BY " + f.Sort)
}

func ginGorm(c *gin.Context) {
	var users []User
	// ruleid: go-sql-injection
	gdb.Raw("SELECT * FROM users WHERE name = '" + c.Query("name") + "'").Scan(&users)
	// ruleid: go-sql-injection
	gdb.Order(c.DefaultQuery("sort", "id")).Find(&users)
	// ruleid: go-sql-injection
	gdb.Where(fmt.Sprintf("name = '%s'", c.Param("name"))).Find(&users)
	// ok: go-sql-injection
	gdb.Where("name = ?", c.Param("name")).Find(&users)
	// ok: go-sql-injection
	gdb.Where(&User{Name: c.Param("name")}).Find(&users)
	// ok: go-sql-injection
	gdb.Where(map[string]interface{}{"name": c.Param("name")}).Find(&users)
}

func ginBind(c *gin.Context) {
	var req struct{ Column string }
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	// ruleid: go-sql-injection
	gdb.Exec("UPDATE stats SET " + req.Column + " = 0 WHERE day = CURRENT_DATE")
}

func echoPgx(c echo.Context, conn *pgx.Conn) error {
	// ruleid: go-sql-injection
	conn.Query(c.Request().Context(), "SELECT * FROM t WHERE a = '"+c.QueryParam("a")+"'")
	// ok: go-sql-injection
	conn.Query(c.Request().Context(), "SELECT * FROM t WHERE a = $1", c.QueryParam("a"))
	return nil
}

func sqlxSelect(w http.ResponseWriter, r *http.Request) {
	var out []Row
	// ruleid: go-sql-injection
	sdb.Select(&out, "SELECT * FROM t WHERE k = '"+r.FormValue("k")+"'")
	// ok: go-sql-injection
	sdb.Select(&out, "SELECT * FROM t WHERE k = ?", r.FormValue("k"))
}

func bound(w http.ResponseWriter, r *http.Request) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = $1", r.URL.Query().Get("name"))
	// ok: go-sql-injection
	db.QueryContext(r.Context(), "SELECT * FROM users WHERE id = ?", r.FormValue("id"))
}

func numeric(w http.ResponseWriter, r *http.Request) {
	n, err := strconv.Atoi(r.FormValue("limit"))
	if err != nil {
		return
	}
	// ok: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM t LIMIT %d", n))
}

func quoted(w http.ResponseWriter, r *http.Request) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM " + pq.QuoteIdentifier(r.FormValue("table")))
}

var allowedColumns = map[string]string{"name": "name", "date": "created_at"}

func allowlist(c *gin.Context) {
	col := allowedColumns[c.Query("sort")]
	// ok: go-sql-injection
	gdb.Order(col).Find(&users)
}

func placeholders(w http.ResponseWriter, r *http.Request) {
	ids := r.URL.Query()["id"]
	args := make([]any, len(ids))
	q := "SELECT * FROM t WHERE id IN (?" + strings.Repeat(",?", len(ids)-1) + ")"
	// ok: go-sql-injection
	db.Query(q, args...)
}

func fromConfig(table string) {
	// Not request data: the table name comes from the caller (configuration).
	// ok: go-sql-injection
	db.Query("SELECT count(*) FROM " + table)
}

func lookalike(w http.ResponseWriter, r *http.Request) {
	// url.Values.Get, not a database call.
	// ok: go-sql-injection
	_ = r.URL.Query().Get("q")
}

func crossFunction(w http.ResponseWriter, r *http.Request) {
	// The concatenation happens in buildQuery: with --enable-interfile its body is analysed.
	// ruleid: go-sql-injection
	db.Query(buildQuery(r.FormValue("q")))
}

func cmpOr(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	// cmp.Or picks the first non-zero value; it is not a query builder.
	// ok: go-sql-injection
	name = cmp.Or(name, "standard")
}

func ginQueryKeys(c *gin.Context) {
	// c.Query reads a request parameter; it is the source here, not a database call.
	// ok: go-sql-injection
	branch := c.Query("branch")
	opts := ListOptions{
		// ok: go-sql-injection
		Branch: c.Query("branch"),
	}
	// ok: go-sql-injection
	switch c.Query("page") {
	case "1":
	}
	// ok: go-sql-injection
	_ = r.URL.Query().Get("x")
	_, _ = branch, opts
}

func echoQueryKeys(c echo.Context) error {
	// ok: go-sql-injection
	q := c.QueryParam("q")
	// ok: go-sql-injection
	vals := c.Request().URL.Query()
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE q = '" + q + "' AND v = '" + vals.Get("v") + "'")
	return nil
}

func fiberRaw(c *fiber.Ctx) error {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + c.Query("name") + "'")
	owner := c.Params("owner")
	// ruleid: go-sql-injection
	gdb.Raw(fmt.Sprintf("SELECT * FROM repos WHERE owner = '%s'", owner))
	// ruleid: go-sql-injection
	db.Exec("DELETE FROM sessions WHERE token = '" + c.Cookies("sid") + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE h = '" + c.Get("X-Tenant") + "'")
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = $1", c.Query("name"))
	n, _ := strconv.Atoi(c.Params("n"))
	// ok: go-sql-injection
	db.Query("SELECT * FROM t LIMIT " + strconv.Itoa(n))
	return nil
}

func fiberBodyParser(c *fiber.Ctx) error {
	var in struct{ Sort string }
	if err := c.BodyParser(&in); err != nil {
		return err
	}
	// ruleid: go-sql-injection
	gdb.Order(in.Sort).Find(&[]User{})
	return nil
}

func echoBind(c echo.Context) error {
	var in struct{ Filter string }
	if err := c.Bind(&in); err != nil {
		return err
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE " + in.Filter)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE p = '" + c.Param("p") + "' OR f = '" + c.FormValue("f") + "'")
	return nil
}

func chiHandler(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM posts WHERE slug = '" + slug + "'")
	// ok: go-sql-injection
	db.Query("SELECT * FROM posts WHERE slug = ?", slug)
}

func irisHandler(ctx iris.Context) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE q = '" + ctx.URLParam("q") + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE id = '" + ctx.Params().Get("id") + "'")
	var in struct{ Col string }
	ctx.ReadJSON(&in)
	// ruleid: go-sql-injection
	db.Query("SELECT " + in.Col + " FROM t")
	id, _ := ctx.Params().GetInt64("id")
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE id = " + strconv.FormatInt(id, 10))
}

type PostController struct{ beego.Controller }

func (c *PostController) Get() {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM posts WHERE tag = '" + c.GetString("tag") + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM posts WHERE id = '" + c.Ctx.Input.Param(":id") + "'")
	// A configuration value read in a beego controller is not request data.
	// ok: go-sql-injection
	db.Query("SELECT * FROM " + beego.AppConfig.String("table"))
	// ok: go-sql-injection
	db.Query("SELECT * FROM posts WHERE tag = ?", c.GetString("tag"))
}

func lambdaHandler(ctx context.Context, req events.APIGatewayProxyRequest) (events.APIGatewayProxyResponse, error) {
	// ruleid: go-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE u = '"+req.QueryStringParameters["user"]+"'")
	var body struct{ Name string }
	json.Unmarshal([]byte(req.Body), &body)
	// ruleid: go-sql-injection
	db.ExecContext(ctx, "INSERT INTO t VALUES ('"+body.Name+"')")
	// ruleid: go-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE id = '"+req.PathParameters["id"]+"'")
	// The request id comes from API Gateway, not from the caller.
	// ok: go-sql-injection
	db.QueryContext(ctx, "SELECT * FROM audit WHERE rid = '"+req.RequestContext.RequestID+"'")
	// ok: go-sql-injection
	db.QueryContext(ctx, "SELECT * FROM t WHERE u = $1", req.QueryStringParameters["user"])
	return events.APIGatewayProxyResponse{}, nil
}

func lambdaV2(ctx context.Context, req *events.APIGatewayV2HTTPRequest) error {
	// ruleid: go-sql-injection
	_, err := db.ExecContext(ctx, fmt.Sprintf("DELETE FROM t WHERE k = '%s'", req.Headers["x-key"]))
	return err
}

// ---- Adversarial cases ----

type r5Server struct{ db *sql.DB }

func (s *r5Server) r5Method(w http.ResponseWriter, r *http.Request) {
	// A handler written as a method.
	// ruleid: go-sql-injection
	s.db.Query("SELECT * FROM t WHERE a = '" + r.URL.Query().Get("a") + "'")
}

func r5Join(w http.ResponseWriter, r *http.Request) {
	parts := []string{"SELECT * FROM t WHERE name =", "'" + r.FormValue("name") + "'"}
	// ruleid: go-sql-injection
	db.Query(strings.Join(parts, " "))
}

func r5Replace(w http.ResponseWriter, r *http.Request) {
	q := strings.Replace("SELECT * FROM t WHERE k = '{k}'", "{k}", r.FormValue("k"), -1)
	// ruleid: go-sql-injection
	db.Query(q)
}

func r5Loop(w http.ResponseWriter, r *http.Request) {
	q := "SELECT * FROM t WHERE 1=1"
	for _, v := range r.URL.Query()["tag"] {
		q += " OR tag = '" + v + "'"
	}
	// ruleid: go-sql-injection
	db.Query(q)
}

func r5Tx(w http.ResponseWriter, r *http.Request) {
	tx, _ := db.Begin()
	stmt := "UPDATE t SET " + r.PostFormValue("col") + " = 1"
	// ruleid: go-sql-injection
	tx.Exec(stmt)
	// ruleid: go-sql-injection
	tx.Prepare(stmt)
}

func r5Ternary(w http.ResponseWriter, r *http.Request) {
	order := r.URL.Query().Get("order")
	if order == "" {
		order = "id"
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t ORDER BY " + order)
}

func r5GinParams(c *gin.Context) {
	// ruleid: go-sql-injection
	gdb.Exec("DELETE FROM t WHERE id = " + c.Params.ByName("id"))
	// ruleid: go-sql-injection
	gdb.Table(c.Query("table")).Find(&users)
	// ruleid: go-sql-injection
	gdb.Select(c.Query("fields")).Find(&users)
	// ruleid: go-sql-injection
	gdb.Where("active = 1").Or("name = '" + c.Query("n") + "'").Find(&users)
	// ruleid: go-sql-injection
	gdb.Not("name = '" + c.Query("n") + "'").Find(&users)
	// ok: go-sql-injection
	gdb.Select("id", "name").Where("name = ?", c.Query("n")).Find(&users)
	// ok: go-sql-injection
	gdb.Table("users").Or("name = ?", c.Query("n")).Find(&users)
}

func r5SwitchAllow(c *gin.Context) {
	col := "id"
	switch c.Query("sort") {
	case "name":
		col = "name"
	case "date":
		col = "created_at"
	}
	// ok: go-sql-injection
	gdb.Order(col).Find(&users)
}

func r5SliceAllow(c *gin.Context) {
	sort := c.Query("sort")
	if !slices.Contains(sortableColumns, sort) {
		c.AbortWithStatus(400)
		return
	}
	// ok: go-sql-injection
	gdb.Order(sort).Find(&users)
}

func r5MapOk(c *gin.Context) {
	sort := c.Query("sort")
	if _, ok := sortableColumns[sort]; !ok {
		c.AbortWithStatus(400)
		return
	}
	// ok: go-sql-injection
	gdb.Order(sort + " DESC").Find(&users)
}

func r5Regexp(w http.ResponseWriter, r *http.Request) {
	col := r.FormValue("col")
	if !identRe.MatchString(col) {
		return
	}
	// ok: go-sql-injection
	db.Query("SELECT " + col + " FROM t")
}

func r5LikeBound(w http.ResponseWriter, r *http.Request) {
	// The request value only reaches the bound argument.
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name LIKE ?", "%"+r.FormValue("q")+"%")
}

func r5Named(w http.ResponseWriter, r *http.Request) {
	// ok: go-sql-injection
	sdb.NamedExec("INSERT INTO t (a) VALUES (:a)", map[string]interface{}{"a": r.FormValue("a")})
}

func r5Bun(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-sql-injection
	bdb.NewRaw("SELECT * FROM t WHERE a = '"+r.FormValue("a")+"'").Scan(r.Context(), &out)
	// ruleid: go-sql-injection
	bdb.NewSelect().Model(&out).OrderExpr(r.FormValue("sort")).Scan(r.Context())
	// ruleid: go-sql-injection
	bdb.NewSelect().Model(&out).ColumnExpr(r.FormValue("cols")).Scan(r.Context())
	// ok: go-sql-injection
	bdb.NewSelect().Model(&out).Where("a = ?", r.FormValue("a")).Scan(r.Context())
}

func r5Xorm(c *gin.Context) {
	// ruleid: go-sql-injection
	engine.SQL("SELECT * FROM t WHERE a = '" + c.Query("a") + "'").Find(&out)
	// ruleid: go-sql-injection
	engine.Desc(c.Query("sort")).Find(&out)
	// ok: go-sql-injection
	engine.Where("a = ?", c.Query("a")).Desc("id").Find(&out)
}

func r5Sprint(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-sql-injection
	db.Exec(fmt.Sprint("DELETE FROM t WHERE k = '", r.FormValue("k"), "'"))
	b := []byte("SELECT * FROM t WHERE k = '")
	b = append(b, r.FormValue("k")...)
	// ruleid: go-sql-injection
	db.Query(string(b))
}

func r5Fasthttp(ctx *fasthttp.RequestCtx) {
	name := string(ctx.QueryArgs().Peek("name"))
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + name + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + string(ctx.FormValue("n")) + "'")
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = ?", string(ctx.QueryArgs().Peek("name")))
}

func (s *r5Server) GetUser(ctx context.Context, req *pb.GetUserRequest) (*pb.GetUserResponse, error) {
	// A gRPC method: the request message is client data.
	// ruleid: go-sql-injection
	s.db.QueryContext(ctx, "SELECT * FROM users WHERE name = '"+req.GetName()+"'")
	// ruleid: go-sql-injection
	s.db.QueryContext(ctx, "SELECT * FROM users ORDER BY "+req.OrderBy)
	// ok: go-sql-injection
	s.db.QueryContext(ctx, "SELECT * FROM users WHERE name = ?", req.GetName())
	// ok: go-sql-injection
	s.db.QueryContext(ctx, fmt.Sprintf("SELECT * FROM users LIMIT %d", req.GetPageSize()))
	return nil, nil
}

func r5GuardAnd(w http.ResponseWriter, r *http.Request) {
	col := r.FormValue("col")
	if col != "" && isValidColumn(col) {
		// Known limit: the engine does not apply a validation found in the right operand of &&.
		// todook: go-sql-injection
		db.Query("SELECT " + col + " FROM t")
	}
	sort := r.FormValue("sort")
	if sort != "" {
		// Checked for emptiness only.
		// ruleid: go-sql-injection
		db.Query("SELECT * FROM t ORDER BY " + sort)
	}
}

func r5BoundStructNumbers(c *gin.Context) {
	var req struct {
		Limit int
		Sort  string
	}
	if err := c.ShouldBindJSON(&req); err != nil {
		return
	}
	// ok: go-sql-injection
	gdb.Raw(fmt.Sprintf("SELECT * FROM t LIMIT %d", req.Limit)).Scan(&users)
	// ok: go-sql-injection
	gdb.Raw("SELECT * FROM t LIMIT " + strconv.Itoa(req.Limit)).Scan(&users)
	// ruleid: go-sql-injection
	gdb.Raw(fmt.Sprintf("SELECT * FROM t ORDER BY %s LIMIT %d", req.Sort, req.Limit)).Scan(&users)
}

func r5Prepared(w http.ResponseWriter, r *http.Request) {
	stmt, err := db.Prepare("SELECT id FROM users WHERE name = ? AND pass = ?")
	if err != nil {
		return
	}
	// The arguments of a prepared statement are bound values.
	// ok: go-sql-injection
	stmt.QueryRow(r.FormValue("name"), r.FormValue("pass"))
	// ok: go-sql-injection
	stmt.Exec(r.FormValue("name"))
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfSqlInjectionAllowed = []string{"a", "b"}

const xfSqlInjectionPublicHost = "www.example.com"

func xfSqlInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

func xfSqlInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfSqlInjectionSink(r.URL.Query().Get("v"), w)
}

func xfSqlInjectionIdent(v string) string { return v }

func xfSqlInjectionConst(v string) string { return "fixed" }

func xfSqlInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + xfSqlInjectionIdent(r.URL.Query().Get("v")) + "'")
}

func xfSqlInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + xfSqlInjectionConst(r.URL.Query().Get("v")) + "'")
}

func xfSqlInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfSqlInjectionAllowed, v) {
		return
	}
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

func xfSqlInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfSqlInjectionClean(r.URL.Query().Get("v"), w)
}

type xfSqlInjectionService struct{}

func (s *xfSqlInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

func (s *xfSqlInjectionService) Build(v string) string { return "x" + v }

type xfSqlInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfSqlInjectionImpl struct{}

func (xfSqlInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

type xfSqlInjectionAPI struct {
	svc    *xfSqlInjectionService
	runner xfSqlInjectionRunner
	store  xfSqlInjectionStore
}

func (a *xfSqlInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfSqlInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfSqlInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

func xfSqlInjectionOuter(v string, w http.ResponseWriter) { xfSqlInjectionInner(v, w) }

func xfSqlInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfSqlInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfSqlInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + row.Name + "'")
}

func (a *xfSqlInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + built + "'")
}

// A helper that reads the request for the handlers.
func xfSqlInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfSqlInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfSqlInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + xfSqlInjectionParam(r) + "'")
}

func (a *xfSqlInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + v + "'")
}

// A function that returns an *http.Response works on an outgoing request.
func xfSqlInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + r.URL.Query().Get("v") + "'")
	return nil, nil
}

// A record loaded from the database by a key of the request holds what the
// application stored, not the key (real case: an identity server's
// GetApplication(id) followed by the application's configured table or URL).
type xfSqliApp struct {
	Owner, Name, Target string
}

type xfSqliEngine struct{}

func (e *xfSqliEngine) Get(rec interface{}) (bool, error) { return true, nil }

var xfSqliOrmer = &xfSqliEngine{}

func xfSqliGetApp(owner, name string) (*xfSqliApp, error) {
	app := xfSqliApp{Owner: owner, Name: name}
	if _, err := xfSqliOrmer.Get(&app); err != nil {
		return nil, err
	}
	return &app, nil
}

func xfSqliLoadedRecord(w http.ResponseWriter, r *http.Request) {
	app, _ := xfSqliGetApp("org", r.URL.Query().Get("id"))
	// ok: go-sql-injection
	db.Query("SELECT COUNT(*) FROM " + app.Target)
}

func xfSqliBuiltRecord(w http.ResponseWriter, r *http.Request) {
	app := xfSqliApp{Target: r.URL.Query().Get("t")}
	// ruleid: go-sql-injection
	db.Query("SELECT COUNT(*) FROM " + app.Target)
}

// The request context an application wraps around the request (macaron,
// flamego, a Git forge's *context.Context).
func xfSqliAppContext(c *context.Context) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + c.Query("ref") + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + c.Params(":name") + "'")
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + c.Req.URL.Query().Get("x") + "'")
	// What the middleware loaded for the route is not the request value.
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + c.Repo.Name + "'")
}

// The standard library's context carries no request value.
func xfSqliStdContext(ctx context.Context, name string) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE n = '" + name + "'")
}

// A query builder's expression literals and the arguments after a constant
// fragment are bind values (real case: a music server's repositories built
// on squirrel, reached from its REST handlers).
type xfSqliPlaylistRepo struct{}

func (r *xfSqliPlaylistRepo) findBy(cond squirrel.Sqlizer) {
	// ok: go-sql-injection
	sel := squirrel.Select("*").From("playlist").Where(cond)
	xfSqliRun(sel)
}

func xfSqliBuilderBinds(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	repo := &xfSqliPlaylistRepo{}
	repo.findBy(squirrel.Eq{"path": id})

	sub := squirrel.Select("id").From("media_file")
	sub = sub.Where("id = ?", id)
	// ok: go-sql-injection
	ins := squirrel.Insert("playlist_tracks").Columns("id").Select(sub)
	xfSqliRun(ins)

	inner := squirrel.Select("id").From("media_file").Where(squirrel.Eq{"id": id})
	oidSql, args, _ := inner.ToSql()
	// ok: go-sql-injection
	outer := squirrel.Select("x").From("y").Where("oid not in ("+oidSql+")", args...)
	xfSqliRun(outer)
}

func xfSqliBuilderText(w http.ResponseWriter, r *http.Request) {
	order := r.URL.Query().Get("sort")
	// ruleid: go-sql-injection
	q := squirrel.Select("x").From("y").OrderBy(order)
	xfSqliRun(q)
	// ruleid: go-sql-injection
	sub := squirrel.Select("id").From("media_file").Where("id = " + order)
	// ruleid: go-sql-injection
	xfSqliRun(squirrel.Insert("t").Select(sub))
}

// The sort direction is checked against asc and desc in a helper before it
// is appended (real case: a smart playlist's criteria).
type xfSqliCriteria struct {
	Sort, Order string
}

func (c xfSqliCriteria) orderBy() string {
	mapped := "title"
	if c.Order != "" {
		if strings.EqualFold(c.Order, "asc") || strings.EqualFold(c.Order, "desc") {
			mapped = mapped + " " + c.Order
		}
	}
	return mapped
}

func (c xfSqliCriteria) rawOrderBy() string {
	return c.Sort + " " + c.Order
}

func xfSqliSortDirection(w http.ResponseWriter, r *http.Request) {
	c := xfSqliCriteria{Sort: r.URL.Query().Get("sort"), Order: r.URL.Query().Get("order")}
	// ok: go-sql-injection
	db.Query("SELECT * FROM media_file ORDER BY " + c.orderBy())
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM media_file ORDER BY " + c.rawOrderBy())
}

// A helper that reads the pagination parameters for every handler.
func xfSqliPaging(r *http.Request) (int, string, string) {
	values := r.URL.Query()
	return 0, values.Get("search"), values.Get("order")
}

func xfSqliPaged(w http.ResponseWriter, r *http.Request) {
	_, _, order := xfSqliPaging(r)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t ORDER BY " + order)
}

// Named results returned by a bare return are not followed by the engine.
func xfSqliPagingNamed(r *http.Request) (page int, search, order string) {
	order = r.URL.Query().Get("order")
	return
}

func xfSqliPagedNamed(w http.ResponseWriter, r *http.Request) {
	_, _, order := xfSqliPagingNamed(r)
	// todoruleid: go-sql-injection
	db.Query("SELECT * FROM t ORDER BY " + order)
}

// A function that sends the request it was given works on an outgoing one.
type xfSqliUpstream struct{ hc *http.Client }

func (c *xfSqliUpstream) send(req *http.Request) (string, error) {
	target := req.URL.String()
	_, err := c.hc.Do(req)
	// ok: go-sql-injection
	db.Exec("INSERT INTO calls (url) VALUES ('" + target + "')")
	return target, err
}

// An authorizer that completes an outgoing request: req is the request the
// application is about to send (real case: a registry client).
type xfSqliAuthorizer struct{}

func (a *xfSqliAuthorizer) Modify(req *http.Request) error {
	// ok: go-sql-injection
	_, err := db.Exec("INSERT INTO upstream_calls (host) VALUES ('" + req.URL.Host + "')")
	return err
}

// A store method that receives a filter struct: the clauses are constants
// with placeholders, the limit is a number (real case: a note-taking
// server's ListAttachments(ctx, find)).
type xfSqliFind struct {
	ID    *string
	Name  *string
	Limit *int
}

func xfSqliList(find *xfSqliFind) {
	where, args := []string{"1 = 1"}, []any{}
	if v := find.ID; v != nil {
		where, args = append(where, "id = ?"), append(args, *v)
	}
	query := "SELECT * FROM attachment WHERE " + strings.Join(where, " AND ")
	if find.Limit != nil {
		query = fmt.Sprintf("%s LIMIT %d", query, *find.Limit)
	}
	// ok: go-sql-injection
	db.Query(query, args...)
}

func xfSqliListByName(find *xfSqliFind) {
	query := "SELECT * FROM attachment"
	if find.Name != nil {
		query = fmt.Sprintf("%s ORDER BY %s LIMIT %d", query, *find.Name, 10)
	}
	// ruleid: go-sql-injection
	db.Query(query)
}

func xfSqliFindHandler(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	xfSqliList(&xfSqliFind{ID: &id})
	xfSqliListByName(&xfSqliFind{Name: &id})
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
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + in.Name + "'")
}

func p2BindHelper(c *gin.Context) {
	var in p2Form
	if err := helper.CheckBindAndValidate(&in, c); err != nil {
		return
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + in.Name + "'")
}

func p2DecodeHelper(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := decodeJSON(w, r, &in); err != nil {
		return
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + in.Name + "'")
}

func p2DecodeBody(w http.ResponseWriter, r *http.Request) {
	var in p2Form
	if err := render.DecodeJSON(r.Body, &in); err != nil {
		return
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + in.Name + "'")
}

// a helper that loads a record for the handler is not a binder
func p2LoadHelper(c *gin.Context) {
	var rec p2Form
	if err := records.LoadInto(c, &rec); err != nil {
		return
	}
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + rec.Name + "'")
}

func p2ForgeForm(ctx *context.Context, f form.NewRepo) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + f.Name + "'")
}

// a service handed to the handler by the injector is not a form
func p2ForgeService(ctx *context.Context, st store.Repos) {
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + st.Name + "'")
}

func (s *p2Server) p2Connect(ctx context.Context, req *connect.Request[pb.ReadRequest]) (*connect.Response[pb.ReadResponse], error) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + req.Msg.Name + "'")
	return nil, nil
}

func (s *p2Server) p2Stream(stream pb.Files_UploadServer) error {
	msg, err := stream.Recv()
	if err != nil {
		return err
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + msg.Name + "'")
	return nil
}

func p2Hertz(ctx context.Context, c *app.RequestContext) {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + c.Query("name") + "'")
}

func p2Websocket(conn *websocket.Conn) {
	_, msg, err := conn.ReadMessage()
	if err != nil {
		return
	}
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + string(msg) + "'")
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
	// todoruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + name + "'")
	id := p2RequestID(c)
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + id + "'")
}

func p2UseNamedHelper(c *gin.Context) {
	arg, _ := util.JsonArg(c)
	name := arg["name"].(string)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + name + "'")
}

type queryResolver struct{}

type p2DNSResolver struct{}

type p2Filter struct{ Sort string }

func (r *queryResolver) FindFiles(ctx context.Context, filter *p2Filter) error {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + filter.Sort + "'")
	return nil
}

func (r *p2DNSResolver) Resolve(ctx context.Context, filter *p2Filter) error {
	// ok: go-sql-injection
	db.Query("SELECT * FROM t WHERE name = '" + filter.Sort + "'")
	return nil
}

// Pass 2: Table(record) reads the table name from the type of the record.
type p2Account struct {
	Owner string
	Name  string
}

func p2TableRecord(c *gin.Context, account *p2Account) {
	account.Name = c.Query("name")
	// ok: go-sql-injection
	engine.Table(account).ID(account.Owner).Update(account)
	var other p2Account
	other.Name = c.Query("name")
	// ok: go-sql-injection
	engine.Table(&other).Count()
	// ruleid: go-sql-injection
	engine.Table(c.Query("table")).Count()
}

// Pass 2: a condition of a query builder holds bind values.
func p2BuilderCond(c *gin.Context) {
	eq := builder.Eq{}
	eq["from_id"] = c.Query("id")
	// ok: go-sql-injection
	engine.Or(eq).Find(&out)
	// ruleid: go-sql-injection
	engine.Or("from_id = " + c.Query("id")).Find(&out)
}

// Pass 2: a formatted time holds digits and separators only.
type p2Range struct {
	From time.Time
	Key  string
}

func p2Window(c *gin.Context) {
	r := &p2Range{Key: c.Query("key")}
	// ok: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE ts >= toDateTime('%s')", r.From.UTC().Format(time.DateTime)))
	// ruleid: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM t WHERE k = '%s'", r.Key))
}

// Pass 2: comparisons of an expression builder bind their operands, and a
// repository's Query(ctx, filter) takes a record.
type p2FindFilter struct{ Sort string }

func (r *queryResolver) p2FindScenes(ctx context.Context, filter *p2FindFilter, id string) error {
	// ok: go-sql-injection
	q := dialect.From(sceneTable).Where(sceneTable.Col("id").Eq(id))
	// ok: go-sql-injection
	q = q.Where(goqu.Or(sceneTable.Col("title").In(filter.Sort), goqu.Ex{"id": id}))
	// ok: go-sql-injection
	q = q.Select(sceneTable.All())
	// ok: go-sql-injection
	r.repository.Scene.Query(ctx, filter)
	// ok: go-sql-injection
	r.repository.Scene.Query(ctx, p2FindFilter{Sort: filter.Sort})
	// ruleid: go-sql-injection
	db.QueryContext(ctx, "SELECT * FROM scenes ORDER BY "+filter.Sort)
	// ruleid: go-sql-injection
	db.Query(ctx, "SELECT * FROM scenes ORDER BY "+filter.Sort)
	return nil
}

// Pass 2: conditions of the xorm builder bind their operands.
type p2ListOptions struct {
	Status []string
	Owner  string
}

func (o p2ListOptions) ToConds() builder.Cond {
	cond := builder.NewCond()
	cond = cond.And(builder.In("status", o.Status))
	return cond.And(builder.Eq{"owner": o.Owner})
}

func p2Exec(sqlAndArgs ...any) {
	// ok: go-sql-injection
	engine.Exec(sqlAndArgs...)
}

func p2ListRuns(c *gin.Context) {
	opts := p2ListOptions{Status: c.QueryArray("status"), Owner: c.Query("owner")}
	cond := builder.NewCond()
	// ok: go-sql-injection
	cond = cond.And(builder.In("status", opts.Status))
	// ok: go-sql-injection
	engine.Where(cond).Find(&out)
	// ok: go-sql-injection
	engine.Where(opts.ToConds()).Find(&out)
	p2Exec("UPDATE run SET owner = ? WHERE id = 1", opts.Owner)
	// ruleid: go-sql-injection
	engine.Where(builder.Expr("owner = '" + opts.Owner + "'")).Find(&out)
	// ruleid: go-sql-injection
	engine.Where("owner = '" + opts.Owner + "'").Find(&out)
}

// Pass 3: a function named ...Cond returns a condition of the query builder.
func p3AccessCond(col string, userID string) builder.Cond {
	return builder.Eq{col: userID}
}

func p3Search(c *gin.Context) {
	uid := c.Query("uid")
	// ok: go-sql-injection
	engine.And(p3AccessCond("issue.repo_id", uid)).Find(&out)
	// ruleid: go-sql-injection
	engine.And("issue.repo_id = " + uid).Find(&out)
}

// Pass 3: the key of a squirrel condition is a column expression.
func p3RoleFilter(c *gin.Context) {
	role := c.Query("role")
	cond := sq.NotEq{fmt.Sprintf("stats ->> '$.%v'", role): nil}
	q, args, _ := sq.Select("*").From("artist").Where(cond).ToSql()
	// ruleid: go-sql-injection
	db.Query(q, args...)
}

func p3RoleValue(c *gin.Context) {
	role := c.Query("role")
	safe := sq.Eq{"role": role}
	// ok: go-sql-injection
	q, args, _ := sq.Select("*").From("artist").Where(safe).ToSql()
	// ok: go-sql-injection
	db.Query(q, args...)
}

// Pass 3, engine limits kept as minimal cases.
type p3Manager struct{ db *sql.DB }

func p3GetManager() *p3Manager { return new(p3Manager) }

func (m *p3Manager) p3Drop(id string) {
	// A method called on the result of a call (GetManager().Drop(id)) is not
	// resolved, so the flow stops at the call.
	// todoruleid: go-sql-injection
	m.db.Exec("DROP TABLE IF EXISTS failed_" + id)
}

func p3DropHandler(w http.ResponseWriter, r *http.Request) {
	p3GetManager().p3Drop(r.FormValue("id"))
}

type p3QueryBuilder struct {
	body string
	sort string
}

func p3SetSort(qb *p3QueryBuilder, sort string) {
	qb.sort = " ORDER BY " + sort
}

func p3SortHandler(w http.ResponseWriter, r *http.Request) {
	query := p3QueryBuilder{body: "SELECT * FROM files"}
	p3SetSort(&query, r.FormValue("sort"))
	// A field written through a pointer by a helper is not tainted in the caller.
	// todoruleid: go-sql-injection
	db.Query(query.body + query.sort)
}

// Pass 3: the join condition of an xorm session.
func p3Join(c *gin.Context) {
	owner := c.Query("owner")
	// ruleid: go-sql-injection
	engine.Join("INNER", "repository", "repository.owner_id = "+owner).Find(&out)
	// ok: go-sql-injection
	engine.Join("INNER", "repository", "repository.owner_id = ?", owner).Find(&out)
}

// Opengrep 2.2: a form decoder given the form of the request itself.
func p3FormDecode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	r.ParseForm()
	formDecoder.Decode(&in, r.PostForm)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'")
	// ok: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = ?", in.Name)
}

func p3QueryDecode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	formDecoder.Decode(&in, r.URL.Query())
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'")
	var fixed struct{ Name string }
	formDecoder.Decode(&fixed, defaultValues)
	// ok: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + fixed.Name + "'")
}

// Pass 3: oapi-codegen handlers.
type p3API struct{ db *sql.DB }

type p3GetUserRequestObject struct{ Name string }
type p3GetUserResponseObject interface{}

func (a *p3API) P3GetUser(ctx context.Context, request p3GetUserRequestObject) (p3GetUserResponseObject, error) {
	// ruleid: go-sql-injection
	a.db.Query("SELECT * FROM users WHERE name = '" + request.Name + "'")
	// ok: go-sql-injection
	a.db.Query("SELECT * FROM users WHERE name = $1", request.Name)
	return nil, nil
}

type p3FindPetsParams struct{ Tag *string }

func (a *p3API) P3FindPets(ctx echo.Context, params p3FindPetsParams) error {
	// ruleid: go-sql-injection
	a.db.Query("SELECT * FROM pets WHERE tag = '" + *params.Tag + "'")
	return nil
}

func (a *p3API) p3Count(ctx context.Context, opts p3FindPetsParams) error {
	// ok: go-sql-injection
	a.db.Query("SELECT count(*) FROM pets WHERE tag = '" + *opts.Tag + "'")
	return nil
}

// Pass 3: a filter function looked up in a map by name is not followed
// (a function stored in a table), so the request value it is given is lost.
var p3Filters = map[string]func(string, string){"role": p3RoleFilter}

func p3RoleFilter(field string, role string) {
	// todoruleid: go-sql-injection
	db.Query("SELECT * FROM artist WHERE stats ->> '$." + role + "' IS NOT NULL")
}

func p3FilterHandler(w http.ResponseWriter, r *http.Request) {
	p3Filters["role"]("role", r.FormValue("role"))
}

func p3MapDecode(w http.ResponseWriter, r *http.Request) {
	var in struct{ Name string }
	mapstructure.Decode(r.Header, &in)
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + in.Name + "'")
}

// Pass 3: Echo v5 passes the context as a pointer.
func p3EchoV5(c *echo.Context) error {
	// ruleid: go-sql-injection
	db.Query("SELECT * FROM users WHERE name = '" + c.QueryParam("name") + "'")
	return nil
}

// Pass 3: a function named ...Builder returns a statement of the query builder.
func p3NumCommentsBuilder(issueID string) *builder.Builder {
	return builder.Update(builder.Eq{"num_comments": 0}).From("issue").Where(builder.Eq{"id": issueID})
}

func p3UpdateComments(c *gin.Context) {
	// ok: go-sql-injection
	engine.Exec(p3NumCommentsBuilder(c.Query("issue")))
}

// Pass 3: a date parsed from the request and formatted again.
func p3Range(c *gin.Context) {
	from, _ := time.Parse(time.RFC3339, c.Query("from"))
	// ok: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM events WHERE ts >= '%s'", from.UTC().Format(time.DateTime)))
	// ruleid: go-sql-injection
	db.Query(fmt.Sprintf("SELECT * FROM events WHERE ts >= '%s'", c.Query("from")))
}
