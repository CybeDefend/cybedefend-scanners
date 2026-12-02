// Annotated test file for kotlin-path-traversal. Deliberately vulnerable: do not run.
package com.example.files

import io.ktor.server.application.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.nio.file.Path
import java.nio.file.Paths
import org.springframework.web.bind.annotation.*

@RestController
class FileController {
    private val base: Path = Paths.get("/var/app/files")

    @GetMapping("/download")
    fun download(@RequestParam name: String): ByteArray {
        // ruleid: kotlin-path-traversal
        return File("/var/app/files/$name").readBytes()
    }

    @GetMapping("/read")
    fun read(@RequestParam path: String): String {
        // ruleid: kotlin-path-traversal
        return base.resolve(path).toFile().readText()
    }

    @GetMapping("/child")
    fun child(@RequestParam("f") f: String) =
        // ruleid: kotlin-path-traversal
        File(File("/data"), f).readText()

    // --- negatives ---

    @GetMapping("/ok1")
    fun nameOnly(@RequestParam name: String): ByteArray {
        val safe = File(name).name
        // ok: kotlin-path-traversal
        return File("/var/app/files", safe).readBytes()
    }

    @GetMapping("/ok2")
    fun checked(@RequestParam name: String): ByteArray {
        // ok: kotlin-path-traversal
        val p = base.resolve(name).normalize()
        if (!p.startsWith(base)) throw SecurityException("outside base")
        return p.toFile().readBytes()
    }

    fun internal(dir: String): File {
        // ok: kotlin-path-traversal
        return File(dir, "app.log")
    }
}

fun Application.fileRoutes() {
    routing {
        get("/static/{file}") {
            val file = call.parameters["file"]!!
            // ruleid: kotlin-path-traversal
            call.respondFile(File("uploads"), file)
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-path-traversal
            File("/var/app/files/$v").readBytes()
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-path-traversal
        File("/var/app/files/$v").readBytes()
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$v").readBytes()
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$b").readBytes()
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$h").readBytes()
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-path-traversal
    File("/var/app/files/$n").readBytes()
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$q").readBytes()
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$p").readBytes()
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$e").readBytes()

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-path-traversal
    File("/var/app/files/$id").readBytes()

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-path-traversal
    File("/var/app/files/$v").readBytes()
}

class OutgoingCall(val label: String)
