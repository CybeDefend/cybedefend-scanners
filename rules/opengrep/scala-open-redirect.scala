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
    // ruleid: scala-open-redirect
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
    // ruleid: scala-open-redirect
    redirect(params("url"))
  }

  get("/home") {
    // ok: scala-open-redirect
    redirect("/")
  }
}
