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

// --- Adversarial cases ---

@Controller
class ExtraRedirects {

    @GetMapping("/r5/add-header")
    fun addHeader(@RequestParam next: String, response: HttpServletResponse) {
        response.status = 302
        // ruleid: kotlin-open-redirect
        response.addHeader("Location", next)
    }

    @GetMapping("/r5/const-header")
    fun headerConstant(@RequestParam next: String, response: HttpServletResponse) {
        // ruleid: kotlin-open-redirect
        response.setHeader(HttpHeaders.LOCATION, next)
    }

    @GetMapping("/r5/entity")
    fun entityLocation(@RequestParam next: String): ResponseEntity<Void> =
        // ruleid: kotlin-open-redirect
        ResponseEntity.status(HttpStatus.FOUND).location(URI.create(next)).build()

    @GetMapping("/r5/headers")
    fun httpHeaders(@RequestParam next: String): ResponseEntity<Void> {
        val headers = HttpHeaders()
        // ruleid: kotlin-open-redirect
        headers.location = URI.create(next)
        return ResponseEntity(headers, HttpStatus.FOUND)
    }

    @GetMapping("/r5/mav")
    fun modelAndView(@RequestParam next: String): ModelAndView =
        // ruleid: kotlin-open-redirect
        ModelAndView("redirect:$next")

    @GetMapping("/r5/slash-only")
    fun slashTestIsNotEnough(@RequestParam next: String, response: HttpServletResponse) {
        if (!next.startsWith("/")) throw IllegalArgumentException("local paths only")
        // ruleid: kotlin-open-redirect
        response.sendRedirect(next)
    }

    @GetMapping("/r5/elvis")
    fun elvis(@RequestParam(required = false) next: String?, response: HttpServletResponse) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(next ?: "/home")
    }

    @GetMapping("/r5/webflux")
    fun webflux(@RequestParam next: String): Mono<ServerResponse> =
        // ruleid: kotlin-open-redirect
        ServerResponse.temporaryRedirect(URI.create(next)).build()

    // --- negatives ---

    @GetMapping("/r5/ok-local")
    fun localPathChecked(@RequestParam next: String, response: HttpServletResponse) {
        if (!next.startsWith("/") || next.startsWith("//")) throw IllegalArgumentException("local paths only")
        // ok: kotlin-open-redirect
        response.sendRedirect(next)
    }

    @GetMapping("/r5/ok-host")
    fun hostChecked(@RequestParam next: String, response: HttpServletResponse) {
        val host = URI(next).host
        if (host != "www.example.org") throw IllegalArgumentException("foreign host")
        // ok: kotlin-open-redirect
        response.sendRedirect(next)
    }

    @GetMapping("/r5/ok-predicate")
    fun predicate(@RequestParam next: String, response: HttpServletResponse) {
        if (!isSafeRedirectTarget(next)) {
            response.sendRedirect("/home")
            return
        }
        // ok: kotlin-open-redirect
        response.sendRedirect(next)
    }

    @GetMapping("/r5/ok-query")
    fun queryValueOnly(@RequestParam q: String, response: HttpServletResponse) {
        // ok: kotlin-open-redirect
        response.sendRedirect("/search?q=" + q)
    }

    @GetMapping("/r5/ok-query-template")
    fun queryValueTemplate(@RequestParam q: String): String =
        // ok: kotlin-open-redirect
        "redirect:/search?q=$q"

    @GetMapping("/r5/ok-context")
    fun contextPath(@RequestParam page: String, request: HttpServletRequest, response: HttpServletResponse) {
        // ok: kotlin-open-redirect
        response.sendRedirect(request.contextPath + "/pages/" + page)
    }

    @GetMapping("/r5/ok-allow")
    fun allowlist(@RequestParam next: String, response: HttpServletResponse) {
        if (next !in ALLOWED_TARGETS) throw IllegalArgumentException("unknown target")
        // ok: kotlin-open-redirect
        response.sendRedirect(next)
    }

    @GetMapping("/r5/ok-when")
    fun mapped(@RequestParam section: String): String {
        val target = when (section) {
            "billing" -> "/account/billing"
            else -> "/account"
        }
        // ok: kotlin-open-redirect
        return "redirect:$target"
    }

    @GetMapping("/r5/ok-id")
    fun entityId(@RequestParam id: Long): String =
        // ok: kotlin-open-redirect
        "redirect:/orders/$id"

    companion object {
        val ALLOWED_TARGETS = setOf("/home", "/account")
    }
}

fun Route.extraTypedRoutes(database: Database) {
    post("/r5/upload") {
        val title = call.receiveParameters()["title"]!!
        val id = database.addVideo(title)
        // ok: kotlin-open-redirect
        call.respondRedirect(application.href(VideoPage(id)))
    }
}

@Controller
class ExtraBack {
    @PostMapping("/r5/back")
    fun backToReferer(request: HttpServletRequest, response: HttpServletResponse) {
        // ok: kotlin-open-redirect
        response.sendRedirect(request.getHeader("Referer"))
    }

    @PostMapping("/r5/forwarded")
    fun otherHeader(request: HttpServletRequest, response: HttpServletResponse) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(request.getHeader("X-Return-To"))
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class OpenRedirectFlowController(private val openRedirectService: OpenRedirectFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(value)
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        openRedirectService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        openRedirectTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        openRedirectService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-open-redirect
        response.sendRedirect(same)
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-open-redirect
        response.sendRedirect(constant)
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }

    // The called function converts the value to a number first.
    @GetMapping("/flow/parsed")
    fun viaParsed(@RequestParam input: String) {
        runParsed(input)
    }

    private fun runParsed(value: String) {
        val number = value.toInt()
        // ok: kotlin-open-redirect
        response.sendRedirect(number.toString())
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = openRedirectService.findRecord(input)
        // ok: kotlin-open-redirect
        response.sendRedirect(record.name)
    }
}

@Service
class OpenRedirectFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(value)
    }

    suspend fun forward(value: String) {
        OpenRedirectFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(key)
        return FlowRecord("stored")
    }
}

object OpenRedirectFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-open-redirect
        response.sendRedirect(value)
    }
}

fun openRedirectTopLevel(value: String) {
    // ruleid: kotlin-open-redirect
    response.sendRedirect(value)
}

class FlowRecord(val name: String)

// --- Findings read on a real application ---
@RestController
class ConsentController(private val frontend: FrontendUrlProvider) {

    // The request values only go into the query string, percent-encoded by
    // a helper of the application.
    @GetMapping("/oauth2/authorize")
    fun authorize(@RequestParam clientId: String, @RequestParam state: String): ResponseEntity<Void> {
        return redirect(consentPageUrl(mapOf("client_id" to clientId, "state" to state)))
    }

    private fun consentPageUrl(params: Map<String, String?>): String {
        val base = frontend.stableUrl.trimEnd('/')
        return ConsentRedirects.appendQuery(base + "/consent", params.toList())
    }

    // Known false positive (Opengrep 2.1.0): the list of pairs is tainted as a
    // whole, so the constant names keep the taint the encoder removed from
    // the values.
    private fun redirect(location: String): ResponseEntity<Void> {
        // todook: kotlin-open-redirect
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(location)).build()
    }

    @GetMapping("/oauth2/error")
    fun error(@RequestParam reason: String): ResponseEntity<Void> {
        val target = ConsentRedirects.errorPage(frontend.stableUrl, reason)
        // ok: kotlin-open-redirect
        return ResponseEntity.status(HttpStatus.FOUND).location(URI.create(target)).build()
    }
}

object ConsentRedirects {
    fun appendQuery(url: String, params: List<Pair<String, String?>>): String {
        val query = params.mapNotNull { (name, value) -> value?.let { "$name=${encodeQueryValue(it)}" } }
        return url + "?" + query.joinToString("&")
    }

    fun errorPage(base: String, reason: String): String {
        return base + "/error?reason=" + encodeQueryValue(reason)
    }

    fun encodeQueryValue(value: String): String {
        return URLEncoder.encode(value, Charsets.UTF_8).replace("+", "%20")
    }
}

@RestController
class ScreenshotController(private val screenshots: ScreenshotStore) {

    // `location` is a field of the entity, not the Location header.
    @PostMapping("/screenshots")
    fun upload(@RequestBody info: ScreenshotInfoDto) {
        screenshots.save(info.location)
    }
}

@Service
class ScreenshotStore {
    fun save(location: String?) {
        val screenshot = Screenshot()
        // ok: kotlin-open-redirect
        screenshot.location = location
    }
}
