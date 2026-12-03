// Annotated test file for scala-unsafe-reflection. Deliberately vulnerable: do not run.
package example.reflection

import javax.inject.Inject
import scala.reflect.runtime.{universe => ru}

import play.api.mvc._

class PluginController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def load = Action { request =>
    val name = request.getQueryString("plugin").getOrElse("")
    // ruleid: scala-unsafe-reflection
    val cls = Class.forName(name)
    Ok(cls.getDeclaredConstructor().newInstance().toString)
  }

  def handler(kind: String) = Action {
    // ruleid: scala-unsafe-reflection
    val cls = getClass.getClassLoader.loadClass(s"com.example.handlers.$kind")
    Ok(cls.getName)
  }

  def module(name: String) = Action {
    val mirror = ru.runtimeMirror(getClass.getClassLoader)
    // ruleid: scala-unsafe-reflection
    val m = mirror.staticModule(name)
    Ok(m.toString)
  }

  def akka = {
    import akka.http.scaladsl.server.Directives._
    path("codec" / Segment) { codec =>
      // ruleid: scala-unsafe-reflection
      val c = Class.forName("com.example.codecs." + codec)
      complete(c.getName)
    }
  }

  // --- negatives ---

  private val handlers = Map("csv" -> "com.example.handlers.Csv", "json" -> "com.example.handlers.Json")

  def mapped(kind: String) = Action {
    val target = handlers.getOrElse(kind, "com.example.handlers.Csv")
    // ok: scala-unsafe-reflection
    val cls = Class.forName(target)
    Ok(cls.getName)
  }

  def constant = Action {
    // ok: scala-unsafe-reflection
    val cls = Class.forName("org.postgresql.Driver")
    Ok(cls.getName)
  }

  def numeric(id: String) = Action {
    val n = id.toInt
    // ok: scala-unsafe-reflection
    val cls = Class.forName(s"com.example.Handler$n")
    Ok(cls.getName)
  }

  // Not an action: the class name comes from configuration.
  def fromConfig(driver: String): Class[_] = {
    // ok: scala-unsafe-reflection
    Class.forName(driver)
  }
}

// --- Adversarial cases ---
class Round5PluginController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def mapped(kind: String) = Action { request =>
    val className = kind match {
      case "csv"  => "com.example.export.CsvExporter"
      case "json" => "com.example.export.JsonExporter"
      case _      => throw new IllegalArgumentException("unknown exporter")
    }
    // ok: scala-unsafe-reflection
    Ok(Class.forName(className).getName)
  }

  def allowlisted(kind: String) = Action { request =>
    if (!allowedExporters.contains(kind)) throw new IllegalArgumentException("unknown exporter")
    // ok: scala-unsafe-reflection
    Ok(Class.forName(kind).getName)
  }

  def optionMap = Action { request =>
    request.getQueryString("class").map { name =>
      // ruleid: scala-unsafe-reflection
      Ok(Class.forName(name).getName)
    }.getOrElse(BadRequest(""))
  }

  def configuredDriver = Action { request =>
    // ok: scala-unsafe-reflection
    Ok(Class.forName(config.get[String]("db.driver")).getName)
  }
}
