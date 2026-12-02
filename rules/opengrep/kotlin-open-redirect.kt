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

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-open-redirect
            response.sendRedirect(v)
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-open-redirect
            response.sendRedirect(v)
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-open-redirect
            response.sendRedirect(v)
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-open-redirect
        response.sendRedirect(v)
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-open-redirect
        response.sendRedirect(v)
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-open-redirect
        response.sendRedirect(v)
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-open-redirect
            response.sendRedirect(v)
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(v)
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(v)
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-open-redirect
        response.sendRedirect(v)
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-open-redirect
        response.sendRedirect(v)
    }
}

class FrameworkRedirects {
    fun javalin(app: Javalin) {
        app.get("/go") { ctx ->
            // ruleid: kotlin-open-redirect
            ctx.redirect(ctx.queryParam("to")!!)
        }
    }

    @Get("/login")
    fun micronaut(@QueryValue next: String): HttpResponse<*> {
        // ruleid: kotlin-open-redirect
        return HttpResponse.redirect<Any>(URI.create(next))
    }

    fun constant(app: Javalin) {
        app.get("/home") { ctx ->
            // ok: kotlin-open-redirect
            ctx.redirect("/dashboard")
        }
    }
}

fun Route.typedLocations(dao: Dao) {
    post("/login") {
        val form = call.receiveParameters()
        val userId = form["userId"] ?: ""
        // Ktor's typed-location redirect builds the URL from the route class, not from the value.
        // ok: kotlin-open-redirect
        call.redirect(UserPage(userId))
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext, response: jakarta.servlet.http.HttpServletResponse) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-open-redirect
    response.sendRedirect(v)
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext, response: jakarta.servlet.http.HttpServletResponse) {
    val b = ctx.body().asString()
    // ruleid: kotlin-open-redirect
    response.sendRedirect(b)
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext, response: jakarta.servlet.http.HttpServletResponse) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-open-redirect
    response.sendRedirect(h)
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext, response: jakarta.servlet.http.HttpServletResponse) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-open-redirect
    response.sendRedirect(n)
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo, response: jakarta.servlet.http.HttpServletResponse) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-open-redirect
    response.sendRedirect(q)
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>, response: jakarta.servlet.http.HttpServletResponse) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-open-redirect
    response.sendRedirect(p)
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String, response: jakarta.servlet.http.HttpServletResponse) =
    // ruleid: kotlin-open-redirect
    response.sendRedirect(e)

@Get("/mn/{id}")
fun micronautExpressionBody(id: String, response: jakarta.servlet.http.HttpServletResponse) =
    // ruleid: kotlin-open-redirect
    response.sendRedirect(id)

fun notAHandler(request: OutgoingCall, response: jakarta.servlet.http.HttpServletResponse) {
    val v = request.label
    // ok: kotlin-open-redirect
    response.sendRedirect(v)
}

class OutgoingCall(val label: String)
