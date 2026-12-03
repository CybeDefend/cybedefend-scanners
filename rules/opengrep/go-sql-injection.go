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
	// Taint is tracked inside one function: the concatenation happens in buildQuery.
	// todoruleid: go-sql-injection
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
