// Annotated test file for scala-xpath-injection. Deliberately vulnerable: do not run.
package example.xpath

import javax.inject.Inject
import javax.xml.xpath.{XPathConstants, XPathFactory}

import org.w3c.dom.Document
import play.api.mvc._

class CatalogController @Inject() (cc: ControllerComponents, doc: Document) extends AbstractController(cc) {
  private val xpath = XPathFactory.newInstance().newXPath()

  def price = Action { request =>
    val sku = request.getQueryString("sku").getOrElse("")
    // ruleid: scala-xpath-injection
    val v = xpath.evaluate(s"/catalog/item[@sku='$sku']/price", doc)
    Ok(v)
  }

  def login(user: String, pass: String) = Action {
    val expr = "//user[name/text()='" + user + "' and password/text()='" + pass + "']"
    // ruleid: scala-xpath-injection
    val compiled = xpath.compile(expr)
    Ok(compiled.evaluate(doc, XPathConstants.BOOLEAN).toString)
  }

  def akka(doc: Document) = {
    import akka.http.scaladsl.server.Directives._
    parameter("name") { name =>
      val xp = XPathFactory.newInstance().newXPath()
      // ruleid: scala-xpath-injection
      complete(xp.evaluate("//user[@name='" + name + "']/email", doc))
    }
  }

  def header = Action { implicit request =>
    val tenant = request.headers.get("X-Tenant").getOrElse("")
    // ruleid: scala-xpath-injection
    Ok(xpath.compile(s"/tenants/tenant[@id='$tenant']").evaluate(doc))
  }

  // --- negatives ---

  def fixed = Action {
    // ok: scala-xpath-injection
    Ok(xpath.evaluate("/catalog/item[1]/price", doc))
  }

  def byIndex(i: String) = Action {
    val n = i.toInt
    // ok: scala-xpath-injection
    Ok(xpath.evaluate(s"/catalog/item[$n]/price", doc))
  }

  private val allowedFields = Set("price", "name")

  def field(f: String) = Action {
    if (allowedFields.contains(f)) {
      // ok: scala-xpath-injection
      Ok(xpath.evaluate(s"/catalog/item[1]/$f", doc))
    } else BadRequest
  }

  def escaped(sku: String) = Action {
    val safe = escapeXPathLiteral(sku)
    // ok: scala-xpath-injection
    Ok(xpath.evaluate(s"/catalog/item[@sku=$safe]/price", doc))
  }

  // Not an action.
  def internal(path: String): String = {
    // ok: scala-xpath-injection
    xpath.evaluate(path, doc)
  }
}

// --- Adversarial cases ---
class Round5XPathController @Inject() (cc: ControllerComponents, doc: Document) extends AbstractController(cc) {
  def role(user: String) = Action { request =>
    val xpath = XPathFactory.newInstance().newXPath()
    // ruleid: scala-xpath-injection
    Ok(xpath.evaluate(s"/users/user[@name='$user']/role", doc))
  }

  def byIndex(index: String) = Action { request =>
    val xpath = XPathFactory.newInstance().newXPath()
    val i = index.toInt
    // ok: scala-xpath-injection
    Ok(xpath.evaluate(s"/users/user[$i]/name", doc))
  }

  def constant = Action { request =>
    val xpath = XPathFactory.newInstance().newXPath()
    // ok: scala-xpath-injection
    Ok(xpath.evaluate("/users/user[1]/name", doc))
  }
}
