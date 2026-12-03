// Annotated test file for kotlin-cookie-missing-secure-httponly. Deliberately vulnerable: do not run.
package com.example.cookies

import io.ktor.http.*
import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import javax.servlet.http.Cookie
import javax.servlet.http.HttpServletResponse

fun noFlags(response: HttpServletResponse, token: String) {
    val cookie = Cookie("session", token)
    cookie.path = "/"
    // ruleid: kotlin-cookie-missing-secure-httponly
    response.addCookie(cookie)
}

fun explicitFalse(c: Cookie) {
    // ruleid: kotlin-cookie-missing-secure-httponly
    c.secure = false
    // ruleid: kotlin-cookie-missing-secure-httponly
    c.isHttpOnly = false
}

fun window(activity: android.view.Window) {
    // ok: kotlin-cookie-missing-secure-httponly
    activity.setSecure(false)
}

fun sessionCookie(sessionCookie: Cookie) {
    // ruleid: kotlin-cookie-missing-secure-httponly
    sessionCookie.setHttpOnly(false)
}

fun both(response: HttpServletResponse, token: String) {
    val cookie = Cookie("session", token)
    cookie.secure = true
    cookie.isHttpOnly = true
    // ok: kotlin-cookie-missing-secure-httponly
    response.addCookie(cookie)
}

fun delete(response: HttpServletResponse) {
    val cookie = Cookie("session", "")
    cookie.maxAge = 0
    // ok: kotlin-cookie-missing-secure-httponly
    response.addCookie(cookie)
}

fun Application.cookieRoutes() {
    routing {
        get("/login") {
            // ruleid: kotlin-cookie-missing-secure-httponly
            call.response.cookies.append("auth", "token")
            // ok: kotlin-cookie-missing-secure-httponly
            call.response.cookies.append(Cookie("auth", "token", secure = true, httpOnly = true))
            // ok: kotlin-cookie-missing-secure-httponly
            call.response.cookies.append("auth", "token", secure = true, httpOnly = true)
        }
    }
}

class Round5Cookies {
    fun springBuilderInsecure(token: String): ResponseCookie =
        // ruleid: kotlin-cookie-missing-secure-httponly
        ResponseCookie.from("session", token).path("/").httpOnly(true).secure(false).build()

    fun springBuilderReadable(token: String): ResponseCookie =
        // ruleid: kotlin-cookie-missing-secure-httponly
        ResponseCookie.from("session", token).httpOnly(false).secure(true).build()

    fun springBuilderSafe(token: String): ResponseCookie =
        // ok: kotlin-cookie-missing-secure-httponly
        ResponseCookie.from("session", token).httpOnly(true).secure(true).sameSite("Lax").build()

    fun springBuilderFromConfig(token: String, secureCookies: Boolean): ResponseCookie =
        // ok: kotlin-cookie-missing-secure-httponly
        ResponseCookie.from("session", token).httpOnly(true).secure(secureCookies).build()

    fun unrelatedBuilder(channel: ChannelBuilder) {
        // ok: kotlin-cookie-missing-secure-httponly
        channel.secure(false)
    }
}
