// Annotated test file for kotlin-csv-formula-injection. Deliberately vulnerable: do not run.
package com.example.export

import com.github.doyaaaaaken.kotlincsv.dsl.csvWriter
import com.opencsv.CSVWriter
import org.apache.commons.csv.CSVFormat
import org.apache.commons.csv.CSVPrinter
import org.apache.poi.ss.usermodel.Cell
import org.springframework.web.bind.annotation.*
import java.io.StringWriter

@RestController
class ExportController(private val orderRepository: OrderRepository) {

    @GetMapping("/export")
    fun export(@RequestParam name: String, @RequestParam count: Int): String {
        val out = StringWriter()
        val writer = CSVWriter(out)
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", name))
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Title", "Report for $name"))
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", escapeCsvCell(name)))
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Count", count.toString()))
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", "Email"))
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", "'$name"))
        return out.toString()
    }

    @PostMapping("/kotlin-csv")
    fun kotlinCsv(@RequestBody form: NoteForm): String {
        // ruleid: kotlin-csv-formula-injection
        return csvWriter().writeAllAsString(listOf(listOf(form.title))).also { csvWriter().writeAll(listOf(listOf(form.note)), "out.csv") }
    }

    @PostMapping("/commons")
    fun commons(@RequestBody form: NoteForm): String {
        val out = StringWriter()
        val printer = CSVPrinter(out, CSVFormat.DEFAULT)
        // ruleid: kotlin-csv-formula-injection
        printer.printRecord(form.title, form.note)
        var comment = form.comment
        if (comment.startsWith("=") || comment.startsWith("+")) {
            comment = "'" + comment
        }
        // ok: kotlin-csv-formula-injection
        printer.printRecord("comment", comment)
        // Stored rows are not request text (known limit of this rule).
        val orders = orderRepository.findByCustomer(form.customer)
        // ok: kotlin-csv-formula-injection
        orders.forEach { printer.printRecord(it.reference, it.note) }
        return out.toString()
    }

    @GetMapping("/formula")
    fun formula(@RequestParam expr: String, cell: Cell) {
        // ruleid: kotlin-csv-formula-injection
        cell.setCellFormula(expr)
        // ok: kotlin-csv-formula-injection
        cell.setCellFormula("SUM(A1:A3)")
        // ok: kotlin-csv-formula-injection
        cell.setCellValue(expr)
        // ok: kotlin-csv-formula-injection
        println(expr)
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class CsvFormulaInjectionFlowController(private val csvFormulaInjectionService: CsvFormulaInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", value))
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        csvFormulaInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        csvFormulaInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        csvFormulaInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", same))
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", constant))
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestParam input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", number.toString()))
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = csvFormulaInjectionService.findRecord(input)
        // ok: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", record.name))
    }
}

@Service
class CsvFormulaInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", value))
    }

    suspend fun forward(value: String) {
        CsvFormulaInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", key))
        return FlowRecord("stored")
    }
}

object CsvFormulaInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-csv-formula-injection
        writer.writeNext(arrayOf("Name", value))
    }
}

fun csvFormulaInjectionTopLevel(value: String) {
    // ruleid: kotlin-csv-formula-injection
    writer.writeNext(arrayOf("Name", value))
}

class FlowRecord(val name: String)
