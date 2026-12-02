// Annotated test file for scala-regex-injection. Deliberately vulnerable: do not run.
package example.regex

import java.util.regex.Pattern
import javax.inject.Inject
import scala.util.matching.Regex

import akka.http.scaladsl.server.Directives._
import play.api.mvc._

class SearchController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  private val names = Seq("alice", "bob")

  def filter = Action { request =>
    val q = request.getQueryString("q").getOrElse("")
    // .r is not a sink: its one-letter name gives Opengrep no literal to skip
    // files with, and the Scala parser is too slow to run on every file.
    // todoruleid: scala-regex-injection
    val re = q.r
    Ok(names.filter(n => re.findFirstIn(n).isDefined).mkString(","))
  }

  def compile(p: String) = Action {
    // ruleid: scala-regex-injection
    val pattern = Pattern.compile(".*" + p + ".*")
    Ok(names.filter(n => pattern.matcher(n).matches()).mkString(","))
  }

  def matches(p: String) = Action {
    // ruleid: scala-regex-injection
    Ok(names.filter(_.matches(p)).mkString(","))
  }

  def replace(p: String) = Action {
    // ruleid: scala-regex-injection
    Ok("some text".replaceAll(p, "*"))
  }

  def regexObj(p: String) = Action {
    // ruleid: scala-regex-injection
    val r = new Regex(p)
    Ok(r.toString)
  }

  // --- negatives ---

  def quoted(p: String) = Action {
    // ok: scala-regex-injection
    val re = new Regex(Regex.quote(p))
    Ok(names.filter(n => re.findFirstIn(n).isDefined).mkString(","))
  }

  def quotedJava(p: String) = Action {
    // ok: scala-regex-injection
    val pattern = Pattern.compile(".*" + Pattern.quote(p) + ".*")
    Ok(pattern.toString)
  }

  def plain(p: String) = Action {
    // ok: scala-regex-injection
    Ok(names.filter(_.contains(p)).mkString(","))
  }

  def literalReplace(p: String) = Action {
    // ok: scala-regex-injection
    Ok("some text".replace(p, "*"))
  }

  def constantPattern(p: String) = Action {
    // ok: scala-regex-injection
    Ok(p.replaceAll("[^a-z]", ""))
  }

  // Not an action.
  def internal(p: String) = {
    // ok: scala-regex-injection
    p.r
  }
}

object Routes {
  val route = parameter("pattern") { pattern =>
    // ruleid: scala-regex-injection
    complete(Seq("a", "b").filter(_.matches(pattern)).mkString)
  }
}
