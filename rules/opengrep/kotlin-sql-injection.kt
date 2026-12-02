// Annotated test file for kotlin-sql-injection. Deliberately vulnerable: do not run.
package com.example.sqli

import io.ktor.server.application.*
import io.ktor.server.request.*
import io.ktor.server.routing.*
import javax.persistence.EntityManager
import javax.servlet.http.HttpServletRequest
import org.springframework.jdbc.core.JdbcTemplate
import org.springframework.web.bind.annotation.*

@RestController
class UserController(private val jdbcTemplate: JdbcTemplate, private val entityManager: EntityManager) {

    @GetMapping("/users")
    fun byName(@RequestParam name: String): List<Map<String, Any>> {
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
    }

    @GetMapping("/users/{id}")
    fun byId(@PathVariable("id") id: String) =
        // ruleid: kotlin-sql-injection
        entityManager.createNativeQuery("SELECT * FROM users WHERE id = " + id).resultList

    @PostMapping("/search")
    fun search(@RequestBody filter: Filter): Any {
        val sql = "SELECT * FROM users WHERE email = '${filter.email}'"
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.query(sql) { rs, _ -> rs.getString(1) }
    }

    fun servlet(request: HttpServletRequest): Any {
        val order = request.getParameter("order")
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $order")
    }

    // --- negatives ---

    @GetMapping("/ok")
    fun bound(@RequestParam name: String): List<Map<String, Any>> {
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)
    }

    @GetMapping("/ok2")
    fun numeric(@RequestParam page: Int): List<Map<String, Any>> {
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users LIMIT 10 OFFSET ${page * 10}")
    }

    @GetMapping("/ok3")
    fun parsed(@RequestParam limit: String): List<Map<String, Any>> {
        val n = limit.toInt()
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users LIMIT $n")
    }

    fun internal(table: String): List<Map<String, Any>> {
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM $table")
    }

    @GetMapping("/ok4")
    fun cache(@RequestParam key: String, cache: MutableMap<String, String>) {
        // ok: kotlin-sql-injection
        cache.update(key, "x")
    }
}

fun Application.routes(jdbc: JdbcTemplate) {
    routing {
        get("/ktor") {
            val q = call.request.queryParameters["q"]
            // ruleid: kotlin-sql-injection
            jdbc.queryForList("SELECT * FROM items WHERE title LIKE '%$q%'")
        }
        post("/ktor") {
            val body = call.receiveText()
            // ruleid: kotlin-sql-injection
            jdbc.update("INSERT INTO log(line) VALUES ('" + body + "')")
        }
        get("/exposed") {
            val name = call.parameters["name"]
            transaction {
                // ruleid: kotlin-sql-injection
                exec("SELECT * FROM users WHERE name = '$name'")
                // ok: kotlin-sql-injection
                exec("SELECT * FROM users WHERE name = ?", listOf(VarCharColumnType() to name))
            }
        }
        get("/ktor-ok") {
            val q = call.parameters["q"]
            // ok: kotlin-sql-injection
            jdbc.queryForList("SELECT * FROM items WHERE title = ?", q)
        }
    }
}

// Request inputs of Ktor 3 / WebFlux / http4k / Javalin / Micronaut / Quarkus handlers.
class FrameworkSources(private val jdbcTemplate: JdbcTemplate, private val response: HttpServletResponse) {
    fun Route.ktorRoutes() {
        get("/a/{id}") {
            val v = call.pathParameters["id"]
            // ruleid: kotlin-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        }
        get("/b") {
            val v = call.request.header("X-Name")
            // ruleid: kotlin-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        }
        get("/c") {
            val v = call.request.header("X-Count")?.toIntOrNull()
            // ok: kotlin-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        }
    }

    suspend fun webfluxQuery(request: ServerRequest): ServerResponse {
        val v = request.queryParamOrNull("q")
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        return ServerResponse.ok().buildAndAwait()
    }

    fun webfluxPath(request: ServerRequest) {
        val v = request.pathVariable("id")
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
    }

    fun http4kHandler(): HttpHandler = { req: Request ->
        val v = req.query("q")
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        Response(OK)
    }

    fun javalin(app: Javalin) {
        app.get("/x") { ctx ->
            val v = ctx.queryParam("q")
            // ruleid: kotlin-sql-injection
            jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        }
    }

    @Get("/hello/{v}")
    fun micronaut(v: String): String {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
        return "ok"
    }

    @GET
    fun quarkus(@RestQuery v: String) {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
    }

    @Get("/n/{v}")
    fun micronautNumber(v: Int) {
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
    }

    fun notARequest(client: SearchClient) {
        val v = client.query("q")
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$v'")
    }
}


// --- Vert.x, JAX-RS (UriInfo), Micronaut (HttpRequest) and expression-body handlers ---

fun vertxParam(ctx: io.vertx.ext.web.RoutingContext, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val v = ctx.request().getParam("v")
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$v'")
}

fun vertxBody(ctx: io.vertx.ext.web.RoutingContext, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val b = ctx.body().asString()
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$b'")
}

fun vertxHeader(rc: io.vertx.ext.web.RoutingContext, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val h = rc.request().getHeader("X-Value")
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$h'")
}

fun vertxNumber(ctx: io.vertx.ext.web.RoutingContext, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val n = ctx.request().getParam("n").toInt()
    // ok: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$n'")
}

@GET
fun jaxrsUriInfo(@Context uriInfo: jakarta.ws.rs.core.UriInfo, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val q = uriInfo.queryParameters.getFirst("q")
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$q'")
}

@Get("/mn")
fun micronautRequest(request: io.micronaut.http.HttpRequest<*>, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val p = request.parameters.get("p")
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$p'")
}

@GET
fun jaxrsExpressionBody(@QueryParam("e") e: String, jdbc: org.springframework.jdbc.core.JdbcTemplate) =
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$e'")

@Get("/mn/{id}")
fun micronautExpressionBody(id: String, jdbc: org.springframework.jdbc.core.JdbcTemplate) =
    // ruleid: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$id'")

fun notAHandler(request: OutgoingCall, jdbc: org.springframework.jdbc.core.JdbcTemplate) {
    val v = request.label
    // ok: kotlin-sql-injection
    jdbc.queryForList("SELECT * FROM users WHERE name = '$v'")
}

class OutgoingCall(val label: String)
