// Annotated test file for scala-cookie-missing-secure-httponly. Deliberately vulnerable: do not run.
package example.cookies

import akka.http.scaladsl.model.headers.HttpCookie
import play.api.mvc._

object Cookies {
  def make(token: String, servletCookie: javax.servlet.http.Cookie): Unit = {
    // ruleid: scala-cookie-missing-secure-httponly
    val a = Cookie("session", token, secure = false)
    // ruleid: scala-cookie-missing-secure-httponly
    val b = Cookie("session", token, maxAge = Some(3600), httpOnly = false)
    // ruleid: scala-cookie-missing-secure-httponly
    val c = HttpCookie("auth", token, secure = false, httpOnly = true)
    // ruleid: scala-cookie-missing-secure-httponly
    servletCookie.setHttpOnly(false)
    // ruleid: scala-cookie-missing-secure-httponly
    val d = HttpCookie("auth", token).withSecure(false)

    // ok: scala-cookie-missing-secure-httponly
    val e = Cookie("session", token, secure = true, httpOnly = true)
    // ok: scala-cookie-missing-secure-httponly
    val f = HttpCookie("auth", token, secure = true, httpOnly = true)
    // ok: scala-cookie-missing-secure-httponly
    servletCookie.setSecure(true)
  }
}
