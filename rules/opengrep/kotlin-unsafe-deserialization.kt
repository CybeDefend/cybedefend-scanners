// Annotated test file for kotlin-unsafe-deserialization. Deliberately vulnerable: do not run.
package com.example.deser

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.ObjectInputStream
import javax.servlet.http.HttpServletRequest
import org.springframework.web.bind.annotation.*
import org.yaml.snakeyaml.Yaml

@RestController
class ImportController {
    @PostMapping("/import")
    fun import(@RequestBody data: ByteArray): Any {
        // ruleid: kotlin-unsafe-deserialization
        return ObjectInputStream(ByteArrayInputStream(data)).readObject()
    }

    fun servlet(request: HttpServletRequest): Any {
        // ruleid: kotlin-unsafe-deserialization
        return ObjectInputStream(request.inputStream).readObject()
    }

    @PostMapping("/yaml")
    fun yaml(@RequestBody doc: String): Any {
        val yaml = Yaml()
        // ruleid: kotlin-unsafe-deserialization
        return yaml.load(doc)
    }

    // --- negatives ---

    fun cache(file: InputStream): Any {
        // ok: kotlin-unsafe-deserialization
        return ObjectInputStream(file).readObject()
    }

    @PostMapping("/json")
    fun json(@RequestBody doc: String, mapper: com.fasterxml.jackson.databind.ObjectMapper): Any {
        // ok: kotlin-unsafe-deserialization
        return mapper.readValue(doc, Dto::class.java)
    }

    @PostMapping("/yaml-safe")
    fun yamlSafe(@RequestBody doc: String): Any {
        val yaml = Yaml(SafeConstructor(LoaderOptions()))
        // ok: kotlin-unsafe-deserialization
        return yaml.load(doc)
    }

}

fun Application.deserRoutes() {
    routing {
        post("/k") {
            val stream = call.receiveStream()
            // ruleid: kotlin-unsafe-deserialization
            val obj = ObjectInputStream(stream).readObject()
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-unsafe-deserialization
            ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-unsafe-deserialization
            ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-unsafe-deserialization
            ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-unsafe-deserialization
            ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext) {
    val b = ctx.body().asString()
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(b))).readObject()
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(h))).readObject()
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(n))).readObject()
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(q))).readObject()
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(p))).readObject()
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String) =
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(e))).readObject()

@Get("/mn/{id}")
fun micronautExpressionBody(id: String) =
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(id))).readObject()

fun notAHandler(request: OutgoingCall) {
    val v = request.label
    // ok: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(Base64.getDecoder().decode(v))).readObject()
}

class OutgoingCall(val label: String)

// --- Adversarial cases ---

@RestController
class ExtraDeserialize {
    @PostMapping("/r5/fq")
    fun fullyQualified(request: HttpServletRequest): Any {
        // ruleid: kotlin-unsafe-deserialization
        return java.io.ObjectInputStream(request.inputStream).readObject()
    }

    @PostMapping("/r5/hessian")
    fun hessian(request: HttpServletRequest): Any {
        // ruleid: kotlin-unsafe-deserialization
        return Hessian2Input(request.inputStream).readObject()
    }

    @PostMapping("/r5/base64")
    fun base64Body(@RequestBody body: String): Any {
        val bytes = Base64.getDecoder().decode(body)
        // ruleid: kotlin-unsafe-deserialization
        return ObjectInputStream(ByteArrayInputStream(bytes)).use { it.readObject() }
    }

    @PostMapping("/r5/cookie")
    fun cookieValue(@CookieValue("state") state: String): Any {
        val bytes = Base64.getUrlDecoder().decode(state)
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(bytes.inputStream()).use { return it.readObject() }
    }

    @PostMapping("/r5/ok-json")
    fun jackson(@RequestBody body: String): Order {
        // ok: kotlin-unsafe-deserialization
        return objectMapper.readValue(body, Order::class.java)
    }

    @PostMapping("/r5/ok-kx")
    fun kotlinxSerialization(@RequestBody body: String): Order {
        // ok: kotlin-unsafe-deserialization
        return Json.decodeFromString<Order>(body)
    }

    fun internalFile(): Any {
        // ok: kotlin-unsafe-deserialization
        return ObjectInputStream(FileInputStream("/var/app/state.bin")).use { it.readObject() }
    }

    @PostMapping("/r5/ok-safe-yaml")
    fun safeYaml(@RequestBody body: String): Any {
        val yaml = Yaml(SafeConstructor(LoaderOptions()))
        // ok: kotlin-unsafe-deserialization
        return yaml.load(body)
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class UnsafeDeserializationFlowController(private val unsafeDeserializationService: UnsafeDeserializationFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestBody input: ByteArray) {
        runPrivate(input)
    }

    private fun runPrivate(value: ByteArray) {
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(value)).readObject()
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestBody input: ByteArray) {
        unsafeDeserializationService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestBody input: ByteArray) {
        unsafeDeserializationTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestBody input: ByteArray) {
        unsafeDeserializationService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestBody input: ByteArray) {
        val same = unchanged(input)
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(same)).readObject()
    }

    private fun unchanged(s: ByteArray): ByteArray {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestBody input: ByteArray) {
        val constant = constantValue(input)
        // ok: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(constant)).readObject()
    }

    private fun constantValue(s: ByteArray): ByteArray {
        return ByteArray(0)
    }
}

@Service
class UnsafeDeserializationFlowService {
    fun apply(value: ByteArray) {
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(value)).readObject()
    }

    suspend fun forward(value: ByteArray) {
        UnsafeDeserializationFlowHelper.run(value)
    }
}

object UnsafeDeserializationFlowHelper {
    fun run(value: ByteArray) {
        // ruleid: kotlin-unsafe-deserialization
        ObjectInputStream(ByteArrayInputStream(value)).readObject()
    }
}

fun unsafeDeserializationTopLevel(value: ByteArray) {
    // ruleid: kotlin-unsafe-deserialization
    ObjectInputStream(ByteArrayInputStream(value)).readObject()
}
