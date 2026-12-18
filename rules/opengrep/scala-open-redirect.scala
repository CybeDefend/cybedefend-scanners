// Annotated test file for scala-open-redirect. Deliberately vulnerable: do not run.
package example.redirect

import javax.inject.Inject

import akka.http.scaladsl.model.StatusCodes
import akka.http.scaladsl.server.Directives._
import org.scalatra.ScalatraServlet
import play.api.mvc._

class LoginController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def afterLogin = Action { request =>
    val next = request.getQueryString("next").getOrElse("/")
    // ruleid: scala-open-redirect
    Redirect(next)
  }

  def back(returnTo: String) = Action {
    // ruleid: scala-open-redirect
    Redirect(returnTo, SEE_OTHER)
  }

  def referer = Action { implicit request =>
    val target = request.headers.get("Referer").getOrElse("/")
    // Back to the previous page: not attacker-chosen, same verdict as the
    // Java and Kotlin rules.
    // ok: scala-open-redirect
    Results.Redirect(target).flashing("info" -> "saved")
  }

  def withQuery(url: String) = Action {
    // ruleid: scala-open-redirect
    Redirect(s"$url?welcome=1")
  }

  def schemeRelative(host: String) = Action {
    // ruleid: scala-open-redirect
    Redirect("//" + host + "/home")
  }

  // --- negatives ---

  def relative(page: String) = Action {
    // ok: scala-open-redirect
    Redirect(s"/docs/$page")
  }

  def relativeConcat(id: String) = Action {
    // ok: scala-open-redirect
    Redirect("/items/" + id)
  }

  def fixedHost(path: String) = Action {
    // ok: scala-open-redirect
    Redirect(s"https://help.example.com/$path")
  }

  def checked(next: String) = Action {
    if (next.startsWith("/") && !next.startsWith("//")) {
      // ok: scala-open-redirect
      Redirect(next)
    } else {
      Redirect("/")
    }
  }

  def validated(next: String) = Action {
    if (isSafeRedirect(next)) {
      // ok: scala-open-redirect
      Redirect(next)
    } else Redirect("/")
  }

  def reverseRoute(id: Long) = Action {
    // ok: scala-open-redirect
    Redirect(routes.LoginController.relative(id.toString))
  }

  def configuredHost(path: String) = Action {
    // ok: scala-open-redirect
    Redirect(url = s"${Configuration.id.accountUrl}/$path", MOVED_PERMANENTLY)
  }

  def helperBuilt(category: String) = Action {
    // ok: scala-open-redirect
    Redirect(buildArchivePath(category), FOUND)
  }

  def objectHelper(category: String) = Action {
    // ok: scala-open-redirect
    Redirect(ArchiveBuilder.categoryArchivePath(category), FOUND)
  }

  def constant = Action {
    // ok: scala-open-redirect
    Redirect("https://www.example.com/")
  }

  // Not an action: the target comes from configuration.
  def toConfigured(url: String): Result = {
    // ok: scala-open-redirect
    Redirect(url)
  }

  private def isSafeRedirect(u: String): Boolean = u.startsWith("/") && !u.startsWith("//")
}

object RedirectRoutes {
  val route =
    parameter("to") { to =>
      // ruleid: scala-open-redirect
      redirect(to, StatusCodes.Found)
    } ~
      path("go" / Segment) { slug =>
        // ok: scala-open-redirect
        redirect(s"/articles/$slug", StatusCodes.Found)
      }
}

class OldServlet extends ScalatraServlet {

  get("/out") {
    // Known limit: the inter-file analysis skips a statement written directly
    // in a class body, which is where a Scalatra route lives. Found without
    // --enable-interfile.
    // todoruleid: scala-open-redirect
    redirect(params("url"))
  }

  get("/home") {
    // ok: scala-open-redirect
    redirect("/")
  }
}

// --- Adversarial cases ---

class ExtraRedirectController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def optionDefault = Action { request =>
    val next = request.getQueryString("next").getOrElse("/")
    // ruleid: scala-open-redirect
    Redirect(next)
  }

  def seeOther(next: String) = Action { request =>
    // ruleid: scala-open-redirect
    SeeOther(next)
  }

  def found(next: String) = Action { request =>
    // ruleid: scala-open-redirect
    Found(next)
  }

  def locationHeader(next: String) = Action { request =>
    // ruleid: scala-open-redirect
    Status(302).withHeaders("Location" -> next)
  }

  def slashOnly(next: String) = Action { request =>
    // A test on the first slash alone lets "//host" through.
    // todoruleid: scala-open-redirect
    if (next.startsWith("/")) Redirect(next) else Redirect("/")
  }

  // --- negatives ---

  def localChecked(next: String) = Action { request =>
    // ok: scala-open-redirect
    if (next.startsWith("/") && !next.startsWith("//")) Redirect(next) else Redirect("/")
  }

  def hostChecked(next: String) = Action { request =>
    val host = new java.net.URI(next).getHost
    if (host != "www.example.org") throw new IllegalArgumentException("foreign host")
    // ok: scala-open-redirect
    Redirect(next)
  }

  def queryValue(q: String) = Action { request =>
    // ok: scala-open-redirect
    Redirect("/search?q=" + q)
  }

  def reverseRoute(id: String) = Action { request =>
    // ok: scala-open-redirect
    Redirect(routes.OrderController.show(id))
  }

  def matchAllowlist(section: String) = Action { request =>
    val target = section match {
      case "billing" => "/account/billing"
      case _         => "/account"
    }
    // ok: scala-open-redirect
    Redirect(target)
  }

  def setAllowlist(next: String) = Action { request =>
    if (!allowedTargets.contains(next)) throw new IllegalArgumentException("unknown target")
    // ok: scala-open-redirect
    Redirect(next)
  }
}

class ExtraRedirectShapes @Inject() (cc: ControllerComponents) extends AbstractController(cc) {

  def ownBaseAndPath = Action { request =>
    // ok: scala-open-redirect
    MovedPermanently(baseUrl + "/git" + request.path)
  }

  def queryStringKept(section: String) = Action { request =>
    // ok: scala-open-redirect
    Found(s"${pathWithoutEdition(sectionId)}?${request.rawQueryString}")
  }

  def foldOverLocalPaths(competitionId: Long) = Action { request =>
    val url = request.body.asFormUrlEncoded.get.get("group").flatMap(_.headOption)
      .fold(s"/admin/tables/$competitionId")(group => s"/admin/tables/$competitionId/$group")
    // ok: scala-open-redirect
    SeeOther(url)
  }

  def foldIdentity = Action { request =>
    val url = request.getQueryString("next").fold("/")(n => n)
    // ruleid: scala-open-redirect
    SeeOther(url)
  }

  def requestValueFirst = Action { request =>
    val next = request.getQueryString("next").getOrElse("")
    // ruleid: scala-open-redirect
    Found(next + "/done")
  }
}

class ExtraBackController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def otherHeader = Action { request =>
    // ruleid: scala-open-redirect
    Redirect(request.headers.get("X-Return-To").getOrElse("/"))
  }
}

class ExtraOwnBaseController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  def ownBasePathAndQuery = Action { request =>
    val query = if (request.rawQueryString.isEmpty) "" else "?" + request.rawQueryString
    // ok: scala-open-redirect
    MovedPermanently(baseUrl + "/git" + request.path + query)
  }
}

class ExtraRedirectServlet(dest: String) extends HttpServlet {
  override def doGet(req: HttpServletRequest, resp: HttpServletResponse): Unit = {
    // A configured destination resolved against the URL of the request itself.
    val newURL = new URL(new URL(req.getRequestURL.toString), dest).toString
    // ok: scala-open-redirect
    resp.sendRedirect(newURL)
  }

  override def doPost(req: HttpServletRequest, resp: HttpServletResponse): Unit = {
    // ruleid: scala-open-redirect
    resp.sendRedirect(req.getParameter("next"))
  }
}

class CommentsController @Inject() (cc: ControllerComponents) extends AbstractController(cc) {
  // local path with a quoted string inside an interpolation
  def afterComment(owner: String, id: String, pull: Boolean) = Action {
    // ok: scala-open-redirect
    Redirect(s"/${owner}/${if (pull) "pull" else "issues"}/$id#comment")
  }

  def afterLogin(next: String, pull: Boolean) = Action {
    // ruleid: scala-open-redirect
    Redirect(s"${next}/${if (pull) "pull" else "issues"}")
  }
}
