//go:build ignore

// Annotated test file for go-csv-formula-injection. Deliberately vulnerable: do not run.
package export

import (
	"bytes"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/gocarina/gocsv"
	"github.com/xuri/excelize/v2"
)

func escapeCSVCell(s string) string {
	if strings.ContainsAny(s[:1], "=+-@\t\r") {
		return "'" + s
	}
	return s
}

func export(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	cw := csv.NewWriter(w)
	// ruleid: go-csv-formula-injection
	cw.Write([]string{"Name", name})
	// ruleid: go-csv-formula-injection
	cw.WriteAll([][]string{{"Title", "Report for " + name}})
	// ok: go-csv-formula-injection
	cw.Write([]string{"Name", escapeCSVCell(name)})
	n, _ := strconv.Atoi(r.FormValue("count"))
	// ok: go-csv-formula-injection
	cw.Write([]string{"Count", strconv.Itoa(n)})
	// ok: go-csv-formula-injection
	cw.Write([]string{"Name", "Email"})
	// ok: go-csv-formula-injection
	cw.Write([]string{"Name", "'" + name})
	// Rows read back from the database are stored data, not request text (known limit).
	orders, _ := store.ListOrders(r.Context(), name)
	for _, o := range orders {
		// ok: go-csv-formula-injection
		cw.Write([]string{o.Ref, o.Note})
	}
	// ok: go-csv-formula-injection
	w.Write([]byte(name))
	var buf bytes.Buffer
	// ok: go-csv-formula-injection
	buf.Write([]byte(name))
	cw.Flush()
}

type row struct{ Note string }

func ginExport(c *gin.Context) {
	note := c.PostForm("note")
	var rows []row
	rows = append(rows, row{Note: note})
	// ruleid: go-csv-formula-injection
	out, _ := gocsv.MarshalString(rows)
	label := c.Query("label")
	if strings.HasPrefix(label, "=") {
		label = strings.TrimLeft(label, "=+-@")
	}
	w := csv.NewWriter(c.Writer)
	// ok: go-csv-formula-injection
	w.Write([]string{label})
	c.String(200, out)
}

func formula(w http.ResponseWriter, r *http.Request) {
	f := excelize.NewFile()
	// ruleid: go-csv-formula-injection
	f.SetCellFormula("Sheet1", "A1", r.FormValue("expr"))
	// ok: go-csv-formula-injection
	f.SetCellFormula("Sheet1", "A2", "SUM(B1:B3)")
	// ok: go-csv-formula-injection
	f.SetCellStr("Sheet1", "A3", r.FormValue("expr"))
}

func writeRows(w http.ResponseWriter, r *http.Request) {
	var cw *csv.Writer = newExportWriter(w)
	// ruleid: go-csv-formula-injection
	cw.Write([]string{r.Header.Get("X-Label")})
}
