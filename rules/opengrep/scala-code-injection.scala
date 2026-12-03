// Annotated test file for scala-code-injection. Deliberately vulnerable: do not run.
package example.code

import javax.inject.Inject
import javax.script.ScriptEngineManager
import scala.reflect.runtime.currentMirror
import scala.tools.reflect.ToolBox
import scala.scalajs.js
import org.scalajs.dom

import akka.http.scaladsl.server.Directives._
import play.api.mvc._

class CalcController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  private val toolbox = currentMirror.mkToolBox()
  private val engine = new ScriptEngineManager().getEngineByName("nashorn")

  def eval = Action { request =>
    val expr = request.getQueryString("expr").getOrElse("1 + 1")
    // ruleid: scala-code-injection
    val result = toolbox.eval(toolbox.parse(expr))
    Ok(result.toString)
  }

  def script(code: String) = Action {
    // ruleid: scala-code-injection
    Ok(engine.eval(code).toString)
  }

  def formula = Action { implicit request =>
    val f = request.body.asText.getOrElse("")
    // ruleid: scala-code-injection
    val tree = toolbox.parse(s"(x: Int) => $f")
    Ok(tree.toString)
  }

  // --- negatives ---

  def fixed = Action {
    // ok: scala-code-injection
    Ok(engine.eval("1 + 2").toString)
  }

  def bindings(x: String) = Action {
    val b = engine.createBindings()
    b.put("x", x)
    // ok: scala-code-injection
    Ok(engine.eval("x.length", b).toString)
  }

  def number(n: String) = Action {
    val v = n.toInt
    // ok: scala-code-injection
    Ok(engine.eval(s"$v * 2").toString)
  }

  // Not an action: the script is a deployment resource.
  def runBundled(source: String): AnyRef = {
    // ok: scala-code-injection
    engine.eval(source)
  }
}

object ScriptRoutes {
  def route(engine: javax.script.ScriptEngine) =
    entity(as[String]) { body =>
      // ruleid: scala-code-injection
      complete(engine.eval(body).toString)
    }
}

object Frontend {
  def run(): Unit = {
    val frag = dom.window.location.hash.drop(1)
    // ruleid: scala-code-injection
    js.eval(frag)
    // ruleid: scala-code-injection
    js.Dynamic.global.eval(dom.document.referrer)
    // ok: scala-code-injection
    js.eval("console.log('ready')")
    // ok: scala-code-injection
    dom.console.log(frag)
  }
}

// --- Adversarial cases ---
class Round5EvalController @Inject() (cc: ControllerComponents, engine: ScriptEngine) extends AbstractController(cc) {
  def formula = Action { request =>
    request.getQueryString("expr").map { expr =>
      // ruleid: scala-code-injection
      Ok(engine.eval(expr).toString)
    }.getOrElse(BadRequest(""))
  }

  def bundledScript = Action { request =>
    // ok: scala-code-injection
    Ok(engine.eval("1 + 1").toString)
  }

  def numericInput(n: String) = Action { request =>
    val value = n.toInt
    // ok: scala-code-injection
    Ok(engine.eval(s"$value * 2").toString)
  }
}
