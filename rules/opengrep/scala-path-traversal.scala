// Annotated test file for scala-path-traversal. Deliberately vulnerable: do not run.
package example.path

import java.io.{File, FileInputStream, FileOutputStream}
import java.nio.file.{Files, Path, Paths}
import javax.inject.Inject
import scala.io.Source

import akka.http.scaladsl.server.Directives._
import org.apache.commons.io.FilenameUtils
import org.scalatra.ScalatraServlet
import play.api.mvc._

class FilesController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  private val baseDir = Paths.get("/srv/app/files")

  def download = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    // ruleid: scala-path-traversal
    Ok.sendFile(new File("/srv/app/files/" + name))
  }

  def read(name: String) = Action {
    // ruleid: scala-path-traversal
    val text = Source.fromFile(s"/srv/app/docs/$name").mkString
    Ok(text)
  }

  def bytes(dir: String, file: String) = Action {
    // ruleid: scala-path-traversal
    val data = Files.readAllBytes(Paths.get("/srv/app", dir, file))
    Ok(data)
  }

  def resolved(file: String) = Action {
    // ruleid: scala-path-traversal
    val p = baseDir.resolve(file)
    Ok(p.toString)
  }

  def write = Action { implicit request =>
    val target = request.headers.get("X-Target").getOrElse("out.txt")
    // ruleid: scala-path-traversal
    val out = new FileOutputStream(new File("/tmp/exports", target))
    out.close()
    Ok("")
  }

  def upload = Action(parse.multipartFormData) { request =>
    request.body.file("doc").map { doc =>
      // ruleid: scala-path-traversal
      doc.ref.moveTo(Paths.get(s"/srv/uploads/${doc.filename}"), replace = true)
      Ok("")
    }.getOrElse(BadRequest)
  }

  // --- negatives ---

  def baseName(name: String) = Action {
    val safe = FilenameUtils.getName(name)
    // ok: scala-path-traversal
    Ok.sendFile(new File("/srv/app/files", safe))
  }

  def fileNameOnly(name: String) = Action {
    val safe = Paths.get(name).getFileName.toString
    // ok: scala-path-traversal
    Ok.sendFile(new File("/srv/app/files/" + safe))
  }

  def numeric(id: Long) = Action {
    // ok: scala-path-traversal
    Ok.sendFile(new File(s"/srv/app/invoices/$id.pdf"))
  }

  def cleaned(name: String) = Action {
    val clean = name.replaceAll("[^A-Za-z0-9._-]", "_")
    // ok: scala-path-traversal
    Ok.sendFile(new File("/srv/app/files/" + clean))
  }

  private val knownReports = Map("daily" -> "daily.csv", "weekly" -> "weekly.csv")

  def report(kind: String) = Action {
    val file = knownReports.getOrElse(kind, "daily.csv")
    // ok: scala-path-traversal
    Ok.sendFile(new File("/srv/app/reports", file))
  }

  def checkedName(owner: String, image: String) = Action {
    // ok: scala-path-traversal
    Ok.sendFile(new File(getUserUploadDir(owner), FileUtil.checkFilename(image)))
  }

  def export = Action { request =>
    val file = db.exportAsSQL(request.getQueryString("tables").toSeq)
    // ok: scala-path-traversal
    Ok.sendFile(new java.io.File(file.getPath))
  }

  def constant = Action {
    // ok: scala-path-traversal
    Ok.sendFile(new File("/srv/app/files/readme.txt"))
  }

  // Not an action: the path comes from configuration.
  def load(configured: String): String = {
    // ok: scala-path-traversal
    Source.fromFile(configured).mkString
  }

  def notAFile(name: String) = Action {
    // ok: scala-path-traversal
    val uri = java.net.URI.create("https://example.com/").resolve(name)
    Ok(uri.toString)
  }
}

object StaticRoutes {
  val route =
    path("files" / Segment) { name =>
      // ruleid: scala-path-traversal
      getFromFile(s"/srv/static/$name")
    } ~
      parameter("doc") { doc =>
        // ruleid: scala-path-traversal
        complete(new String(Files.readAllBytes(Path.of("/srv/docs", doc))))
      } ~
      pathPrefix("assets") {
        // ok: scala-path-traversal
        getFromDirectory("/srv/assets")
      }
}

class FileServlet extends ScalatraServlet {
  get("/raw") {
    val path = params("path")
    // ruleid: scala-path-traversal
    new FileInputStream(path)
  }

  get("/raw2") {
    val path = FilenameUtils.getName(params("path"))
    // ok: scala-path-traversal
    new FileInputStream(new File("/srv/raw", path))
  }
}

// --- Adversarial cases ---

class Round5FileController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  private val baseDir = new File("/var/app/files")

  def parent(dir: String) = Action { request =>
    // ruleid: scala-path-traversal
    Ok.sendFile(new File(dir, "report.txt"))
  }

  def interpolated(name: String) = Action { request =>
    // ruleid: scala-path-traversal
    Ok.sendFile(new File(s"/var/app/files/$name"))
  }

  def nioResolve(name: String) = Action { request =>
    val target = baseDir.toPath.resolve(name)
    // ruleid: scala-path-traversal
    Ok(Files.readAllBytes(target))
  }

  def upload = Action(parse.multipartFormData) { request =>
    request.body.file("doc").map { part =>
      // ruleid: scala-path-traversal
      part.ref.moveTo(new File(baseDir, part.filename), replace = true)
      Ok("stored")
    }.getOrElse(BadRequest("missing"))
  }

  def optionDefault = Action { request =>
    val name = request.getQueryString("name").getOrElse("index.html")
    // ruleid: scala-path-traversal
    Ok(Source.fromFile("/var/app/files/" + name).mkString)
  }

  def prefixWithoutSeparator(name: String) = Action { request =>
    val target = new File(baseDir, name)
    if (!target.getCanonicalPath.startsWith(baseDir.getCanonicalPath)) throw new SecurityException("outside")
    // The prefix test is reported by scala-partial-path-traversal.
    // ok: scala-path-traversal
    Ok(Files.readAllBytes(target.toPath))
  }

  // --- negatives ---

  def uploadNameOnly = Action(parse.multipartFormData) { request =>
    request.body.file("doc").map { part =>
      val leaf = Paths.get(part.filename).getFileName.toString
      // ok: scala-path-traversal
      part.ref.moveTo(new File(baseDir, leaf), replace = true)
      Ok("stored")
    }.getOrElse(BadRequest("missing"))
  }

  def contained(name: String) = Action { request =>
    val target = baseDir.toPath.resolve(name).normalize()
    if (!target.startsWith(baseDir.toPath)) throw new SecurityException("outside")
    // ok: scala-path-traversal
    Ok(Files.readAllBytes(target))
  }

  def dotsRejected(name: String) = Action { request =>
    if (name.contains("..")) throw new IllegalArgumentException("bad name")
    // ok: scala-path-traversal
    Ok.sendFile(new File(baseDir, name))
  }

  def regexChecked(name: String) = Action { request =>
    require(name.matches("[A-Za-z0-9_-]+"), "bad name")
    // ok: scala-path-traversal
    Ok.sendFile(new File(baseDir, s"$name.json"))
  }

  def matchAllowlist(page: String) = Action { request =>
    val file = page match {
      case "terms"   => "terms.html"
      case "privacy" => "privacy.html"
      case _         => throw new IllegalArgumentException("unknown")
    }
    // ok: scala-path-traversal
    Ok.sendFile(new File(baseDir, file))
  }

  def numeric(id: String) = Action { request =>
    val n = id.toLong
    // ok: scala-path-traversal
    Ok.sendFile(new File(baseDir, s"$n.pdf"))
  }
}
