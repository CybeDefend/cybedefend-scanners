// Annotated test file for kotlin-command-injection. Deliberately vulnerable: do not run.
package com.example.cmd

import io.ktor.server.application.*
import io.ktor.server.routing.*
import org.springframework.web.bind.annotation.*

@RestController
class ToolsController {
    @GetMapping("/ping")
    fun ping(@RequestParam host: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $host")
    }

    @GetMapping("/sh")
    fun shell(@RequestParam file: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder("/bin/sh", "-c", "cat " + file).start()
    }

    @GetMapping("/bash")
    fun bash(@RequestParam dir: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(listOf("bash", "-c", "ls $dir")).start()
    }

    @GetMapping("/tool")
    fun tool(@RequestParam tool: String) {
        // ruleid: kotlin-command-injection
        ProcessBuilder(tool, "--version").start()
    }

    // --- negatives ---

    @GetMapping("/ok1")
    fun args(@RequestParam host: String) {
        // ok: kotlin-command-injection
        ProcessBuilder("ping", "-c", "1", host).start()
    }

    @GetMapping("/ok2")
    fun array(@RequestParam host: String) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec(arrayOf("ping", "-c", "1", host))
    }

    @GetMapping("/ok3")
    fun count(@RequestParam n: String) {
        val count = n.toInt()
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c $count localhost")
    }

    fun internal(binary: String) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("$binary --check")
    }

    @GetMapping("/ok4")
    fun other(@RequestParam job: String, executor: JobRunner) {
        // ok: kotlin-command-injection
        executor.exec(job)
    }
}

fun Application.cmdRoutes() {
    routing {
        get("/convert") {
            val name = call.parameters["name"]
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("convert $name out.png")
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-command-injection
            Runtime.getRuntime().exec("ping -c 1 $v")
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-command-injection
        Runtime.getRuntime().exec("ping -c 1 $v")
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $v")
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $b")
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $h")
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $n")
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $q")
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $p")
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $e")

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $id")

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-command-injection
    Runtime.getRuntime().exec("ping -c 1 $v")
}

class OutgoingCall(val label: String)
