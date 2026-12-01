//go:build ignore

// Annotated test file for go-sql-injection. Deliberately vulnerable: do not run.
package sample

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gorilla/mux"
	"github.com/jackc/pgx/v5"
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
