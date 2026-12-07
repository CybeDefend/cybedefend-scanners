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
