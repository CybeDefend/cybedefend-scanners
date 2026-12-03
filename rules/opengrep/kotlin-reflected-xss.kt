// Annotated test file for kotlin-reflected-xss. Deliberately vulnerable: do not run.
package com.example.xss

import io.ktor.http.ContentType
import io.ktor.server.application.*
import io.ktor.server.html.respondHtml
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.util.escapeHTML
import jakarta.servlet.http.HttpServletRequest
import jakarta.servlet.http.HttpServletResponse
import jakarta.ws.rs.GET
import jakarta.ws.rs.Path
import jakarta.ws.rs.Produces
import jakarta.ws.rs.QueryParam
import jakarta.ws.rs.core.MediaType
import kotlinx.html.*
import org.springframework.web.bind.annotation.*
import org.springframework.web.util.HtmlUtils

data class Comment(val author: String, val text: String)

@RestController
class GreetingController {

    @GetMapping("/hello")
    fun hello(@RequestParam name: String): String {
        // ruleid: kotlin-reflected-xss
        return "<h1>Hello $name</h1>"
    }

    @GetMapping("/hello2")
    // ruleid: kotlin-reflected-xss
    fun helloExpr(@RequestParam name: String) = "<p>Welcome, ${name}!</p>"

    @PostMapping("/comment")
    fun comment(@RequestBody c: Comment): String {
        val html = "<div class=\"c\">" + c.text + "</div>"
        // The markup check looks at the returned expression only: a variable built earlier is not reported.
        // todoruleid: kotlin-reflected-xss
        return html
    }

    @GetMapping("/built")
    fun built(@RequestHeader("X-User") user: String): String {
        val page = buildString {
            append("<ul>")
            append(user)
            append("</ul>")
        }
        // todoruleid: kotlin-reflected-xss
        return page
    }

    // --- negatives ---

    @GetMapping("/escaped")
    fun escaped(@RequestParam name: String): String {
        // ok: kotlin-reflected-xss
        return "<h1>Hello ${HtmlUtils.htmlEscape(name)}</h1>"
    }

    @GetMapping("/json", produces = ["application/json"])
    fun json(@RequestParam name: String): String {
        // ok: kotlin-reflected-xss
        return "{\"msg\": \"<b>$name</b>\"}"
    }

    @GetMapping("/plain")
    fun plain(@RequestParam name: String): String {
        // ok: kotlin-reflected-xss
        return "Hello $name"
    }

    @GetMapping("/count")
    fun count(@RequestParam n: Int): String {
        // ok: kotlin-reflected-xss
        return "<b>$n</b>"
    }

    @GetMapping("/view")
    fun view(@RequestParam name: String): String {
        // ok: kotlin-reflected-xss
        return "redirect:/greeting"
    }

    fun notAHandler(name: String): String {
        // ok: kotlin-reflected-xss
        return "<h1>$name</h1>"
    }
}

class LegacyServlet {
    fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        val q = request.getParameter("q")
        // ruleid: kotlin-reflected-xss
        response.writer.println("<p>Results for $q</p>")
    }

    fun doPost(req: HttpServletRequest, resp: HttpServletResponse) {
        // ruleid: kotlin-reflected-xss
        resp.getWriter().write("<i>" + req.getParameter("msg") + "</i>")
    }

    fun api(request: HttpServletRequest, response: HttpServletResponse) {
        response.contentType = "application/json"
        // ok: kotlin-reflected-xss
        response.writer.write("{\"q\":\"" + request.getParameter("q") + "\"}")
    }

    fun escapedServlet(request: HttpServletRequest, response: HttpServletResponse) {
        val q = HtmlUtils.htmlEscape(request.getParameter("q"))
        // ok: kotlin-reflected-xss
        response.writer.println("<p>Results for $q</p>")
    }

    fun fileWriter(request: HttpServletRequest, out: java.io.File) {
        // ok: kotlin-reflected-xss
        out.bufferedWriter().write(request.getParameter("q"))
    }
}

fun Application.module() {
    routing {
        get("/ktor") {
            val name = call.request.queryParameters["name"]
            // ruleid: kotlin-reflected-xss
            call.respondText("<h2>$name</h2>", ContentType.Text.Html)
        }
        get("/ktor2/{id}") {
            val id = call.parameters["id"]
            call.respondHtml {
                body {
                    // ok: kotlin-reflected-xss
                    h1 { +"Item $id" }
                    unsafe {
                        // ruleid: kotlin-reflected-xss
                        +"<span>$id</span>"
                    }
                }
            }
        }
        post("/ktor3") {
            val body = call.receiveText()
            // ok: kotlin-reflected-xss
            call.respondText("Received $body")
        }
        post("/ktor4") {
            val form = call.receiveParameters()
            val msg = form["msg"]
            // ok: kotlin-reflected-xss
            call.respondText("<p>${msg?.escapeHTML()}</p>", ContentType.Text.Html)
        }
        get("/ktor5") {
            val name = call.request.queryParameters["name"]
            // ok: kotlin-reflected-xss
            call.respondText("<h2>$name</h2>", ContentType.Text.Plain)
        }
    }
}

@Path("/jaxrs")
class JaxRsResource {
    @GET
    @Produces(MediaType.TEXT_HTML)
    fun page(@QueryParam("q") q: String): String {
        // ruleid: kotlin-reflected-xss
        return "<html><body>$q</body></html>"
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    fun data(@QueryParam("q") q: String): String {
        // ok: kotlin-reflected-xss
        return "{\"html\": \"<b>$q</b>\"}"
    }
}

fun javalin(ctx: io.javalin.http.Context) {
    val who = ctx.queryParam("who")
    // ruleid: kotlin-reflected-xss
    ctx.html("<b>$who</b>")
}

fun vertx(ctx: io.vertx.ext.web.RoutingContext) {
    val who = ctx.request().getParam("who")
    // ruleid: kotlin-reflected-xss
    ctx.response().putHeader("content-type", "text/html").end("<b>$who</b>")
}

// --- Adversarial cases ---

class Round5Servlet : HttpServlet() {
    override fun doGet(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        response.contentType = "text/html"
        // ruleid: kotlin-reflected-xss
        response.writer.printf("<p>Hello %s</p>", name)
    }

    fun names(request: HttpServletRequest, response: HttpServletResponse) {
        val out = StringBuilder()
        for (n in request.parameterNames) {
            out.append("<li>" + n + "</li>")
        }
        // ruleid: kotlin-reflected-xss
        response.writer.write(out.toString())
    }

    fun owasp(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        // ok: kotlin-reflected-xss
        response.writer.write("<p>" + org.owasp.encoder.Encode.forHtml(name) + "</p>")
    }

    fun esapi(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        // ok: kotlin-reflected-xss
        response.writer.write("<p>" + ESAPI.encoder().encodeForHTML(name) + "</p>")
    }

    fun springEscape(request: HttpServletRequest, response: HttpServletResponse) {
        val name = org.springframework.web.util.HtmlUtils.htmlEscape(request.getParameter("name"))
        // ok: kotlin-reflected-xss
        response.writer.printf("<p>Hello %s</p>", name)
    }

    fun jsonAnswer(request: HttpServletRequest, response: HttpServletResponse) {
        val name = request.getParameter("name")
        response.contentType = "application/json"
        // ok: kotlin-reflected-xss
        response.writer.write("{\"name\": \"$name\"}")
    }

    fun numeric(request: HttpServletRequest, response: HttpServletResponse) {
        val page = request.getParameter("page").toInt()
        // ok: kotlin-reflected-xss
        response.writer.write("<p>Page $page</p>")
    }
}
