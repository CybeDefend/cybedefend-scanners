// Annotated test file for kotlin-ssrf. Deliberately vulnerable: do not run.
package com.example.ssrf

import io.ktor.client.*
import io.ktor.client.request.*
import io.ktor.server.application.*
import io.ktor.server.routing.*
import java.net.URL
import java.net.URLEncoder
import org.springframework.web.bind.annotation.*
import org.springframework.web.client.RestTemplate
import org.springframework.web.reactive.function.client.WebClient

@RestController
class FetchController(private val restTemplate: RestTemplate, private val webClient: WebClient) {
    @GetMapping("/fetch")
    fun fetch(@RequestParam url: String): String {
        // ruleid: kotlin-ssrf
        return URL(url).readText()
    }

    @GetMapping("/proxy")
    fun proxy(@RequestParam target: String): String? {
        // ruleid: kotlin-ssrf
        return restTemplate.getForObject(target, String::class.java)
    }

    @GetMapping("/status")
    fun status(@RequestParam host: String): Any {
        // ruleid: kotlin-ssrf
        return webClient.get().uri("http://$host/status").retrieve()
    }

    @GetMapping("/conn")
    fun conn(@RequestParam("cb") cb: String): Int {
        val u = URL(cb)
        // ruleid: kotlin-ssrf
        val c = u.openConnection() as java.net.HttpURLConnection
        return c.responseCode
    }

    // --- negatives ---

    @GetMapping("/ok1")
    fun fixedHost(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/$id", String::class.java)
    }

    @GetMapping("/ok2")
    fun template(@RequestParam id: String): String? {
        // ok: kotlin-ssrf
        return restTemplate.getForObject("https://api.example.com/users/{id}", String::class.java, id)
    }

    fun internal(configured: String): String {
        // ok: kotlin-ssrf
        return URL(configured).readText()
    }
}

fun Application.proxyRoutes(client: HttpClient) {
    routing {
        get("/k") {
            val target = call.request.queryParameters["url"]!!
            // ruleid: kotlin-ssrf
            client.get(target)
        }
        get("/k-ok") {
            val q = call.request.queryParameters["q"]!!
            // ok: kotlin-ssrf
            client.get("https://search.example.com/api?q=" + URLEncoder.encode(q, "UTF-8"))
        }
        get("/k-map") {
            val key = call.parameters["key"]
            val cache = mapOf("a" to "b")
            // ok: kotlin-ssrf
            cache.get(key)
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-ssrf
            URL(v).readText()
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-ssrf
        URL(v).readText()
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-ssrf
        URL(v).readText()
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-ssrf
        URL(v).readText()
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-ssrf
            URL(v).readText()
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-ssrf
        URL(v).readText()
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-ssrf
        URL(v).readText()
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-ssrf
        URL(v).readText()
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-ssrf
        URL(v).readText()
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-ssrf
    URL(v).readText()
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-ssrf
    URL(b).readText()
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-ssrf
    URL(h).readText()
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-ssrf
    URL(n).readText()
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-ssrf
    URL(q).readText()
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-ssrf
    URL(p).readText()
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-ssrf
    URL(e).readText()

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-ssrf
    URL(id).readText()

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-ssrf
    URL(v).readText()
}

class OutgoingCall(val label: String)
