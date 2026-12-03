// Annotated test file for scala-csv-formula-injection. Deliberately vulnerable: do not run.
package controllers

import com.github.tototoshi.csv.CSVWriter
import org.apache.commons.csv.{CSVFormat, CSVPrinter}
import play.api.mvc._
import java.io.{File, StringWriter}

class ExportController(cc: ControllerComponents, orders: OrderRepository) extends AbstractController(cc) {

  def export = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    val writer = CSVWriter.open(new File("out.csv"))
    // ruleid: scala-csv-formula-injection
    writer.writeRow(List("Name", name))
    // ruleid: scala-csv-formula-injection
    writer.writeAll(List(List(s"Report for $name")))
    // ok: scala-csv-formula-injection
    writer.writeRow(List("Name", escapeCsvCell(name)))
    // ok: scala-csv-formula-injection
    writer.writeRow(List("Length", name.length))
    // ok: scala-csv-formula-injection
    writer.writeRow(List("Name", "Email"))
    // ok: scala-csv-formula-injection
    writer.writeRow(List("Name", "'" + name))
    Ok("done")
  }

  def commons(label: String) = Action { request =>
    val out = new StringWriter()
    val printer = new CSVPrinter(out, CSVFormat.DEFAULT)
    // ruleid: scala-csv-formula-injection
    printer.printRecord(label)
    // Stored rows are not request text (known limit of this rule).
    val rows = orders.findByCustomer(label)
    // ok: scala-csv-formula-injection
    rows.foreach(o => printer.printRecord(o.reference, o.note))
    Ok(out.toString)
  }

  def formula = Action { request =>
    val expr = request.headers.get("X-Expr").getOrElse("")
    // ruleid: scala-csv-formula-injection
    sheet.getRow(0).getCell(0).setCellFormula(expr)
    // ok: scala-csv-formula-injection
    sheet.getRow(0).getCell(1).setCellValue(expr)
    // ok: scala-csv-formula-injection
    println(expr)
    Ok("done")
  }
}

// --- Adversarial cases ---
class Round5ExportController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def numericCell(amount: String) = Action { request =>
    val value = amount.toLong
    val writer = new CSVWriter(new StringWriter())
    // ok: scala-csv-formula-injection
    writer.writeNext(Array("total", value.toString))
    Ok("")
  }

  def constantRow = Action { request =>
    val writer = new CSVWriter(new StringWriter())
    // ok: scala-csv-formula-injection
    writer.writeNext(Array("id", "name", "total"))
    Ok("")
  }
}
