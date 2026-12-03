// Annotated test file for scala-template-injection. Deliberately vulnerable: do not run.
package example.ssti

import java.io.{StringReader, StringWriter}
import javax.inject.Inject

import freemarker.template.{Configuration, Template}
import org.apache.velocity.VelocityContext
import org.apache.velocity.app.Velocity
import org.fusesource.scalate.{TemplateEngine, TemplateSource}
import play.api.mvc._

class MailController @Inject() (cc: ControllerComponents, cfg: Configuration) extends AbstractController(cc) {
  private val engine = new TemplateEngine

  def preview = Action { request =>
    val tpl = request.body.asText.getOrElse("")
    val out = new StringWriter()
    // ruleid: scala-template-injection
    Velocity.evaluate(new VelocityContext(), out, "preview", tpl)
    Ok(out.toString)
  }

  def freemarker(source: String) = Action {
    // ruleid: scala-template-injection
    val t = new Template("user", new StringReader(source), cfg)
    Ok(t.toString)
  }

  def scalate(text: String) = Action {
    // ruleid: scala-template-injection
    Ok(engine.layout(TemplateSource.fromText("user.ssp", text)))
  }

  def mustache(body: String, mf: com.github.mustachejava.MustacheFactory) = Action {
    // ruleid: scala-template-injection
    val m = mf.compile(new StringReader(body), "user")
    Ok(m.toString)
  }

  def concat = Action { implicit request =>
    val greeting = request.getQueryString("greeting").getOrElse("Hello")
    val out = new StringWriter()
    // ruleid: scala-template-injection
    Velocity.evaluate(new VelocityContext(), out, "greet", greeting + " ${user.name}")
    Ok(out.toString)
  }

  // --- negatives ---

  def fixedTemplate(name: String) = Action {
    val ctx = new VelocityContext()
    ctx.put("name", name)
    val out = new StringWriter()
    // ok: scala-template-injection
    Velocity.evaluate(ctx, out, "greeting", "Hello $name")
    Ok(out.toString)
  }

  def fromFile(name: String) = Action {
    // ok: scala-template-injection
    val t = cfg.getTemplate("mail/welcome.ftl")
    Ok(t.toString)
  }

  def fixedFreemarker(name: String) = Action {
    val model = new java.util.HashMap[String, AnyRef]()
    model.put("name", name)
    // ok: scala-template-injection
    val t = new Template("greeting", new StringReader("Hello ${name}"), cfg)
    Ok(t.toString)
  }

  // Not an action: templates come from the application's resources.
  def render(source: String): String = {
    // ok: scala-template-injection
    new Template("internal", new StringReader(source), cfg).toString
  }
}

// --- Adversarial cases ---
class Round5TemplateController @Inject() (cc: ControllerComponents, cfg: Configuration) extends AbstractController(cc) {
  def preview = Action { request =>
    request.body.asText.map { source =>
      // ruleid: scala-template-injection
      val template = new Template("preview", new StringReader(source), cfg)
      Ok(template.toString)
    }.getOrElse(BadRequest(""))
  }

  def bundled(name: String) = Action { request =>
    // ok: scala-template-injection
    val template = cfg.getTemplate("welcome.ftl")
    val out = new StringWriter()
    template.process(Map("name" -> name).asJava, out)
    Ok(out.toString)
  }
}
