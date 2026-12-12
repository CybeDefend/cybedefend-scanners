// Annotated test file for java-csv-formula-injection. Deliberately vulnerable: do not run.
package com.example.export;

import com.opencsv.CSVWriter;
import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVPrinter;
import org.apache.poi.ss.usermodel.Cell;
import jakarta.servlet.http.HttpServletRequest;
import java.io.StringWriter;
import java.util.List;
import org.springframework.web.bind.annotation.*;

@RestController
public class ExportController {

    private final OrderRepository orderRepository;
    private final CsvMapper csvMapper = new CsvMapper();

    @GetMapping("/export")
    public String export(@RequestParam String name, @RequestParam int count) throws Exception {
        StringWriter out = new StringWriter();
        CSVWriter writer = new CSVWriter(out);
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", name});
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Title", "Report for " + name});
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", escapeCsvCell(name)});
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", CsvUtils.sanitizeFormula(name)});
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Count", String.valueOf(count)});
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", "Email"});
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", "'" + name});
        return out.toString();
    }

    @PostMapping("/commons")
    public String commons(@RequestBody NoteForm form) throws Exception {
        StringWriter out = new StringWriter();
        CSVPrinter printer = new CSVPrinter(out, CSVFormat.DEFAULT);
        // ruleid: java-csv-formula-injection
        printer.printRecord(form.getTitle(), form.getNote());
        String comment = form.getComment();
        if (comment.startsWith("=") || comment.startsWith("+")) {
            comment = "'" + comment;
        }
        // ok: java-csv-formula-injection
        printer.printRecord("comment", comment);
        // Stored rows are not request text (known limit of this rule).
        List<Order> orders = orderRepository.findByCustomer(form.getCustomer());
        for (Order o : orders) {
            // ok: java-csv-formula-injection
            printer.printRecord(o.getReference(), o.getNote());
        }
        return out.toString();
    }

    @PostMapping("/jackson")
    public String jackson(@RequestBody List<Row> rows) throws Exception {
        // ruleid: java-csv-formula-injection
        return csvMapper.writerFor(Row.class).with(schema).writeValueAsString(rows);
    }

    public void servlet(HttpServletRequest request, Cell cell, CSVWriter csvWriter, BufferedSink sink) throws Exception {
        String expr = request.getParameter("expr");
        // ruleid: java-csv-formula-injection
        cell.setCellFormula(expr);
        // ok: java-csv-formula-injection
        cell.setCellFormula("SUM(A1:A3)");
        // ok: java-csv-formula-injection
        cell.setCellValue(expr);
        // ruleid: java-csv-formula-injection
        csvWriter.writeAll(List.of(new String[] {request.getHeader("X-Label")}));
        // ok: java-csv-formula-injection
        sink.writeAll(Okio.source(request.getInputStream()));
        // ok: java-csv-formula-injection
        System.out.print(expr);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Extra_java_csv_formula_injection {

    void export(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) throws Exception {
        CSVPrinter printer = new CSVPrinter(resp.getWriter(), CSVFormat.DEFAULT);
        // ruleid: java-csv-formula-injection
        printer.printRecord(req.getParameter("name"), "x");
        // ok: java-csv-formula-injection
        printer.printRecord("constant", "x");
        // ok: java-csv-formula-injection
        printer.printRecord(Integer.parseInt(req.getParameter("count")), "x");
    }
}

// --- Flows across methods and classes (inter-procedural analysis) ---

@RestController
class CsvFormulaInjectionFlowController {
    private CsvFormulaInjectionFlowService service;
    private CSVWriter writer;

    @GetMapping("/flow/service")
    public void throughServiceAndDao(@RequestParam String value) throws Exception {
        service.run(value);
    }

    @GetMapping("/flow/lookup-name")
    public void throughMethodNamedLikeALookup(@RequestParam String value) throws Exception {
        CsvFormulaInjectionFlowRecord record = service.findRecord(value);
        String label = service.getLabelByKey(value);
    }

    @GetMapping("/flow/record-helper")
    public void storedRecordPassedToHelper(@RequestParam String value) throws Exception {
        service.storedRecordPassedToHelper(value);
        service.storedRecordPassedInline(value);
    }

    @PostMapping("/flow/form")
    public void throughFormObject(@RequestBody CsvFormulaInjectionFlowForm form) throws Exception {
        service.runForm(form);
    }

    @GetMapping("/flow/bean")
    public void beanFilledFromRequest(@RequestParam String value) throws Exception {
        CsvFormulaInjectionFlowForm form = new CsvFormulaInjectionFlowForm();
        form.setValue(value);
        // Known limit: the class is in the project and its accessor reads the
        // field without "this.", which the inter-file analysis does not tie to
        // the object. Found without --enable-interfile.
        // todoruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", form.getValue()});
    }

    @GetMapping("/flow/built")
    public void valueBuiltByHelper(@RequestParam String value) throws Exception {
        String built = service.decorate(value);
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", built});
    }

    @GetMapping("/flow/constant")
    public void constantReturnedByHelper(@RequestParam String value) throws Exception {
        String fixed = service.fixedFor(value);
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", fixed});
    }

    @GetMapping("/flow/number")
    public void numberParsedInCallee(@RequestParam String value) throws Exception {
        service.runNumber(value);
    }

    @GetMapping("/flow/record")
    public void storedRecordFromRepository(@RequestParam String value) throws Exception {
        CsvFormulaInjectionFlowRecord record = service.findRecord(value);
        record.setNote(value);
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", record.getLabel()});
    }
}

class CsvFormulaInjectionFlowService {
    private CsvFormulaInjectionFlowDao dao;
    private CsvFormulaInjectionFlowRepository repository;
    private CSVWriter writer;

    void run(String v) throws Exception {
        dao.exec(v.trim());
    }

    void storedRecordPassedToHelper(String key) throws Exception {
        CsvFormulaInjectionFlowRecord record = repository.selectRecordByKey(key);
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", labelOf(record)});
    }

    void storedRecordPassedInline(String key) throws Exception {
        useRecord(repository.findByKey(key));
    }

    private void useRecord(CsvFormulaInjectionFlowRecord record) throws Exception {
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", record.getLabel()});
    }

    private String labelOf(CsvFormulaInjectionFlowRecord record) {
        return record.getLabel();
    }

    CsvFormulaInjectionFlowRecord findRecord(String key) throws Exception {
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", key});
        return repository.findByKey(key);
    }

    String getLabelByKey(String key) throws Exception {
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", key});
        return repository.findByKey(key).getLabel();
    }

    void runForm(CsvFormulaInjectionFlowForm form) throws Exception {
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", form.getValue()});
        String copy = form.getValue();
        dao.exec(copy);
    }

    String decorate(String v) {
        return v + "-suffix";
    }

    String fixedFor(String v) {
        return "constant";
    }

    void runNumber(String v) throws Exception {
        int n = Integer.parseInt(v);
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", String.valueOf(n)});
    }

    void neverCalledWithRequestData(String v) throws Exception {
        // ok: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", v});
    }
}

class CsvFormulaInjectionFlowDao {
    private CSVWriter writer;

    void exec(String v) throws Exception {
        // ruleid: java-csv-formula-injection
        writer.writeNext(new String[] {"Name", v});
    }
}

interface CsvFormulaInjectionFlowRepository {
    CsvFormulaInjectionFlowRecord findByKey(String key);
}

class CsvFormulaInjectionFlowRecord {
    private String label;

    private String note;

    public String getLabel() {
        return label;
    }

    public void setNote(String note) {
        this.note = note;
    }
}

class CsvFormulaInjectionFlowForm {
    private String value;

    public String getValue() {
        return value;
    }

    public void setValue(String value) {
        this.value = value;
    }
}
