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

// --- Adversarial cases ---
object Round5Cookies {
  // ok: scala-cookie-missing-secure-httponly
  def secure(value: String) = Cookie("session", value, secure = true, httpOnly = true)

  // ruleid: scala-cookie-missing-secure-httponly
  def positional(value: String) = Cookie("session", value, None, "/", None, secure = false)

  // ok: scala-cookie-missing-secure-httponly
  def flagFromConfig(value: String) = Cookie("session", value, secure = config.secureCookies)

  // ok: scala-cookie-missing-secure-httponly
  def otherBooleanSetter(c: FeatureToggle) = c.setEnabled(false)
}
