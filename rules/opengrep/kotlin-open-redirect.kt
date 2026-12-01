// Annotated test file for kotlin-open-redirect. Deliberately vulnerable: do not run.
package com.example.redirect

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import javax.servlet.http.HttpServletRequest
import javax.servlet.http.HttpServletResponse
import org.springframework.stereotype.Controller
import org.springframework.web.bind.annotation.*

@Controller
class LoginController {
    @GetMapping("/done")
    fun done(@RequestParam returnTo: String): String {
        // ruleid: kotlin-open-redirect
        return "redirect:$returnTo"
    }

    @GetMapping("/done2")
    fun done2(@RequestParam next: String): String {
        // ruleid: kotlin-open-redirect
        return "redirect:" + next
    }

    fun servlet(request: HttpServletRequest, response: HttpServletResponse) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(request.getParameter("url"))
    }

    // --- negatives ---

    @GetMapping("/owners")
    fun owner(@RequestParam id: String): String {
        // ok: kotlin-open-redirect
        return "redirect:/owners/$id"
    }

    fun fixed(response: HttpServletResponse) {
        // ok: kotlin-open-redirect
        response.sendRedirect("/home")
    }
}

fun Application.redirectRoutes() {
    routing {
        get("/go") {
            val target = call.request.queryParameters["to"]!!
            // ruleid: kotlin-open-redirect
            call.respondRedirect(target)
        }
        get("/go-ok") {
            val tab = call.request.queryParameters["tab"]
            // ok: kotlin-open-redirect
            call.respondRedirect("/account?tab=$tab")
        }
    }
}
