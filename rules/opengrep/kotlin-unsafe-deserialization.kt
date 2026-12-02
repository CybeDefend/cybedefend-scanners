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
