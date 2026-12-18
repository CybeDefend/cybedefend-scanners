// Annotated test file for scala-xss-raw-html. Deliberately vulnerable: do not run.
package example.xss

import javax.inject.Inject

import akka.http.scaladsl.model._
import akka.http.scaladsl.server.Directives._
import org.apache.commons.text.StringEscapeUtils
import play.api.mvc._
import play.twirl.api.{Html, HtmlFormat}
import scalatags.Text.all._

class PageController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def greet = Action { request =>
    val name = request.getQueryString("name").getOrElse("")
    // ruleid: scala-xss-raw-html
    Ok(views.html.page(Html(s"<b>Hello $name</b>")))
  }

  def bio(text: String) = Action {
    // ruleid: scala-xss-raw-html
    Ok(views.html.profile(HtmlFormat.raw(text)))
  }

  def raw = Action { implicit request =>
    val msg = request.body.asText.getOrElse("")
    // ruleid: scala-xss-raw-html
    Ok("<html><body>" + msg + "</body></html>").as(HTML)
  }

  def mime(q: String) = Action {
    // ruleid: scala-xss-raw-html
    Ok(s"<p>Results for $q</p>").as("text/html; charset=utf-8")
  }

  def tags(title: String) = Action {
    // ruleid: scala-xss-raw-html
    val page = html(body(h1(raw(title))))
    // ok: scala-xss-raw-html
    Ok(page.render).as(HTML)
  }

  // --- negatives ---

  def escaped(name: String) = Action {
    // ok: scala-xss-raw-html
    Ok(views.html.page(Html("<b>Hello " + HtmlFormat.escape(name) + "</b>")))
  }

  def commonsEscaped(name: String) = Action {
    val safe = StringEscapeUtils.escapeHtml4(name)
    // ok: scala-xss-raw-html
    Ok(s"<p>$safe</p>").as(HTML)
  }

  def plainText(name: String) = Action {
    // ok: scala-xss-raw-html
    Ok(s"Hello $name")
  }

  def json(name: String) = Action {
    // ok: scala-xss-raw-html
    Ok(s"""{"name": "$name"}""").as(JSON)
  }

  def twirlEscapes(name: String) = Action {
    // ok: scala-xss-raw-html
    Ok(views.html.page(name))
  }

  def scalatagsText(title: String) = Action {
    // ok: scala-xss-raw-html
    Ok(html(body(h1(title))).render).as(HTML)
  }

  def count(n: Int) = Action {
    // ok: scala-xss-raw-html
    Ok(Html(s"<b>$n</b>"))
  }

  // Not an action: the markup comes from the CMS store.
  def render(stored: String): Html = {
    // ok: scala-xss-raw-html
    Html(stored)
  }
}

object HtmlRoutes {
  val route =
    parameter("q") { q =>
      // ruleid: scala-xss-raw-html
      complete(HttpEntity(ContentTypes.`text/html(UTF-8)`, s"<h1>$q</h1>"))
    } ~
      parameter("q") { q =>
        // ok: scala-xss-raw-html
        complete(HttpEntity(ContentTypes.`text/plain(UTF-8)`, s"query: $q"))
      }
}

class LegacyServlet extends javax.servlet.http.HttpServlet {
  override def doGet(request: javax.servlet.http.HttpServletRequest, response: javax.servlet.http.HttpServletResponse): Unit = {
    val who = request.getParameter("who")
    // ruleid: scala-xss-raw-html
    response.getWriter.write("<p>" + who + "</p>")
  }
}

// --- Adversarial cases ---

class ExtraHtmlController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def optionMap = Action { implicit request =>
    val result = request.getQueryString("q").map { text =>
      // ruleid: scala-xss-raw-html
      Ok(Html(text))
    }.getOrElse(Ok(""))
    result
  }

  def cookieValue = Action { implicit request =>
    request.cookies.get("banner").map { c =>
      // ruleid: scala-xss-raw-html
      Ok(Html(c.value))
    }.getOrElse(Ok(""))
  }

  def formFold = Action { implicit request =>
    val bound = commentForm.bindFromRequest()
    // ruleid: scala-xss-raw-html
    bound.fold(bad => BadRequest("bad form"), data => Ok(Html(data.text)))
  }

  def requestHeaderParameter(rh: RequestHeader) = {
    val name = rh.getQueryString("name").getOrElse("")
    // ruleid: scala-xss-raw-html
    Html(s"<b>$name</b>")
  }

  // --- negatives ---

  def escapedOption = Action { implicit request =>
    request.getQueryString("q").map { text =>
      // ok: scala-xss-raw-html
      Ok(Html(HtmlFormat.escape(text).body))
    }.getOrElse(Ok(""))
  }

  def numericOption = Action { implicit request =>
    request.getQueryString("page").map(_.toInt).map { page =>
      // ok: scala-xss-raw-html
      Ok(Html(s"<p>Page $page</p>"))
    }.getOrElse(Ok(""))
  }

  def configuredBanner = Action { implicit request =>
    config.getOptional[String]("banner.html").map { banner =>
      // ok: scala-xss-raw-html
      Ok(Html(banner))
    }.getOrElse(Ok(""))
  }

  def plainText = Action { implicit request =>
    request.getQueryString("q").map { text =>
      // ok: scala-xss-raw-html
      Ok(text)
    }.getOrElse(Ok(""))
  }
}

// --- Flows across methods (inter-procedural analysis) ---

trait FormHelpers {
  // the request value is read by a helper and escaped by another one
  def text(name: String)(implicit request: HttpServletRequest): Html = {
    // ok: scala-xss-raw-html
    Html(s"""<input type="text" name="${escape(name)}" value="${escape(param(name))}">""")
  }

  def rawText(name: String)(implicit request: HttpServletRequest): Html = {
    // ruleid: scala-xss-raw-html
    Html(s"""<p>${param(name)}</p>""")
  }

  private def param(name: String)(implicit request: HttpServletRequest): String =
    request.getParameter(name)

  private def escape(value: String): String =
    value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;")
}
