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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

var xfCsvFormulaInjectionAllowed = []string{"a", "b"}

const xfCsvFormulaInjectionPublicHost = "www.example.com"

func xfCsvFormulaInjectionSink(v string, w http.ResponseWriter) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

func xfCsvFormulaInjectionHandlerA(w http.ResponseWriter, r *http.Request) {
	xfCsvFormulaInjectionSink(r.URL.Query().Get("v"), w)
}

func xfCsvFormulaInjectionIdent(v string) string { return v }

func xfCsvFormulaInjectionConst(v string) string { return "fixed" }

func xfCsvFormulaInjectionHandlerB(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", xfCsvFormulaInjectionIdent(r.URL.Query().Get("v"))})
}

func xfCsvFormulaInjectionHandlerC(w http.ResponseWriter, r *http.Request) {
	// ok: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", xfCsvFormulaInjectionConst(r.URL.Query().Get("v"))})
}

func xfCsvFormulaInjectionClean(v string, w http.ResponseWriter) {
	if !slices.Contains(xfCsvFormulaInjectionAllowed, v) {
		return
	}
	// ok: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

func xfCsvFormulaInjectionHandlerD(w http.ResponseWriter, r *http.Request) {
	xfCsvFormulaInjectionClean(r.URL.Query().Get("v"), w)
}

type xfCsvFormulaInjectionService struct{}

func (s *xfCsvFormulaInjectionService) Run(v string, w http.ResponseWriter) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

func (s *xfCsvFormulaInjectionService) Build(v string) string { return "x" + v }

type xfCsvFormulaInjectionRunner interface {
	Do(v string, w http.ResponseWriter)
}

type xfCsvFormulaInjectionImpl struct{}

func (xfCsvFormulaInjectionImpl) Do(v string, w http.ResponseWriter) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

type xfCsvFormulaInjectionAPI struct {
	svc    *xfCsvFormulaInjectionService
	runner xfCsvFormulaInjectionRunner
	store  xfCsvFormulaInjectionStore
}

func (a *xfCsvFormulaInjectionAPI) handleE(w http.ResponseWriter, r *http.Request) {
	a.svc.Run(r.URL.Query().Get("v"), w)
}

func (a *xfCsvFormulaInjectionAPI) handleH(w http.ResponseWriter, r *http.Request) {
	a.runner.Do(r.URL.Query().Get("v"), w)
}

func xfCsvFormulaInjectionInner(v string, w http.ResponseWriter) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

func xfCsvFormulaInjectionOuter(v string, w http.ResponseWriter) { xfCsvFormulaInjectionInner(v, w) }

func xfCsvFormulaInjectionHandlerF(w http.ResponseWriter, r *http.Request) {
	xfCsvFormulaInjectionOuter(r.URL.Query().Get("v"), w)
}

func (a *xfCsvFormulaInjectionAPI) handleI(w http.ResponseWriter, r *http.Request) {
	// The store is not part of this file: what it returns with an error is a stored record.
	row, err := a.store.Load(r.URL.Query().Get("v"))
	if err != nil {
		return
	}
	// ok: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", row.Name})
}

func (a *xfCsvFormulaInjectionAPI) handleJ(w http.ResponseWriter, r *http.Request) {
	built := a.svc.Build(r.URL.Query().Get("v"))
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", built})
}

// A helper that reads the request for the handlers.
func xfCsvFormulaInjectionParam(r *http.Request) string { return r.URL.Query().Get("v") }

func (a *xfCsvFormulaInjectionAPI) param(r *http.Request) (string, error) {
	return r.URL.Query().Get("v"), nil
}

func xfCsvFormulaInjectionHandlerG(w http.ResponseWriter, r *http.Request) {
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", xfCsvFormulaInjectionParam(r)})
}

func (a *xfCsvFormulaInjectionAPI) handleK(w http.ResponseWriter, r *http.Request) {
	v, _ := a.param(r)
	// ruleid: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", v})
}

// A function that returns an *http.Response works on an outgoing request.
func xfCsvFormulaInjectionForward(r *http.Request) (*http.Response, error) {
	// ok: go-csv-formula-injection
	csv.NewWriter(w).Write([]string{"Name", r.URL.Query().Get("v")})
	return nil, nil
}
