// Annotated test file for scala-command-injection. Deliberately vulnerable: do not run.
package example.cmd

import javax.inject.Inject
import scala.sys.process._

import akka.http.scaladsl.server.Directives._
import org.scalatra.ScalatraServlet
import play.api.mvc._

class ToolsController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def ping = Action { request =>
    val host = request.getQueryString("host").getOrElse("localhost")
    // ruleid: scala-command-injection
    val out = s"ping -c 1 $host".!!
    Ok(out)
  }

  def convert(file: String) = Action {
    // ruleid: scala-command-injection
    val code = ("convert /uploads/" + file + " /tmp/out.png").!
    Ok(code.toString)
  }

  def shell = Action { implicit request =>
    val cmd = request.body.asText.getOrElse("")
    // ruleid: scala-command-injection
    Seq("sh", "-c", cmd).!
    Ok("")
  }

  def bash = Action { implicit request =>
    val dir = request.headers.get("X-Dir").getOrElse("/")
    // ruleid: scala-command-injection
    val lines = Process(Seq("/bin/bash", "-c", s"ls -la $dir")).lazyLines
    Ok(lines.mkString("\n"))
  }

  def runtime(name: String) = Action {
    // ruleid: scala-command-injection
    Runtime.getRuntime.exec("git log --author=" + name)
    Ok("")
  }

  def builder(tool: String) = Action {
    // ruleid: scala-command-injection
    new ProcessBuilder(tool, "--version").start()
    Ok("")
  }

  def builderShell(script: String) = Action {
    // ruleid: scala-command-injection
    new ProcessBuilder("bash", "-c", script).start()
    Ok("")
  }

  def processString = Action { request =>
    val target = request.getQueryString("t").get
    // ruleid: scala-command-injection
    Process("nslookup " + target).!
    Ok("")
  }

  // --- negatives ---

  def argList(file: String) = Action {
    // ok: scala-command-injection
    val code = Seq("convert", "--", s"/uploads/$file", "/tmp/out.png").!
    Ok(code.toString)
  }

  def argProcess = Action { request =>
    val repo = request.getQueryString("repo").getOrElse("")
    // ok: scala-command-injection
    Process(Seq("git", "clone", "--", repo, "/tmp/r")).!
    Ok("")
  }

  def argBuilder(file: String) = Action {
    // ok: scala-command-injection
    new ProcessBuilder("wc", "-l", file).start()
    Ok("")
  }

  def constant = Action {
    // ok: scala-command-injection
    val up = "uptime".!!
    Ok(up)
  }

  def numeric = Action { request =>
    val n = request.getQueryString("n").map(_.toInt).getOrElse(1)
    // ok: scala-command-injection
    s"seq $n".!!
    Ok("")
  }

  private val allowedTools = Set("uptime", "df", "free")

  def allowlisted(tool: String) = Action {
    if (allowedTools.contains(tool)) {
      // ok: scala-command-injection
      tool.!!
    }
    Ok("")
  }

  def notify(user: String) = Action {
    // ok: scala-command-injection
    notifier ! user
    Ok("")
  }

  // Not an action: the command comes from configuration.
  def fromConfig(command: String): Int = {
    // ok: scala-command-injection
    command.!
  }
}

object AdminRoutes {
  val route =
    parameter("pkg") { pkg =>
      // ruleid: scala-command-injection
      complete(s"apt-cache show $pkg".!!)
    } ~
      path("logs" / Segment) { service =>
        // ok: scala-command-injection
        complete(Seq("journalctl", "-u", service, "--no-pager").!!)
      } ~
      formField("cmd") { cmd =>
        // ruleid: scala-command-injection
        complete(os.proc("bash", "-c", cmd).call().out.text())
      }
}

class AdminServlet extends ScalatraServlet {
  get("/du") {
    val path = params("path")
    // ruleid: scala-command-injection
    ("du -sh " + path).!!
  }

  get("/du2") {
    val path = params.getOrElse("path", "/")
    // ok: scala-command-injection
    Seq("du", "-sh", "--", path).!!
  }
}
