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

// --- Adversarial cases ---

@RestController
class ExtraSql(
    private val jdbcTemplate: JdbcTemplate,
    private val named: NamedParameterJdbcTemplate,
    private val databaseClient: DatabaseClient,
    private val jdbcClient: JdbcClient,
    private val dsl: DSLContext,
    private val dataSource: DataSource,
    private val em: EntityManager,
) {
    @GetMapping("/r5/conditions")
    fun conditionsJoined(@RequestParam name: String, @RequestParam(required = false) city: String?): Any {
        val conditions = mutableListOf<String>()
        conditions.add("name = '$name'")
        if (city != null) conditions += "city = '$city'"
        val sql = "SELECT * FROM users WHERE " + conditions.joinToString(" AND ")
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList(sql)
    }

    @GetMapping("/r5/trim")
    fun rawString(@RequestParam name: String): Any {
        val sql = """
            SELECT id, name
            FROM users
            WHERE name = '$name'
        """.trimIndent()
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList(sql)
    }

    @GetMapping("/r5/builder")
    fun stringBuilder(@RequestParam sort: String): Any {
        val sb = StringBuilder("SELECT * FROM users ORDER BY ")
        sb.append(sort)
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList(sb.toString())
    }

    @GetMapping("/r5/statement")
    fun plainJdbc(@RequestParam id: String) {
        dataSource.connection.use { conn ->
            // ruleid: kotlin-sql-injection
            conn.createStatement().executeQuery("SELECT * FROM users WHERE id = '$id'")
        }
    }

    @GetMapping("/r5/prepared")
    fun preparedButConcatenated(@RequestParam id: String) {
        val connection = dataSource.connection
        // ruleid: kotlin-sql-injection
        connection.prepareStatement("SELECT * FROM users WHERE id = '" + id + "'").executeQuery()
    }

    @GetMapping("/r5/r2dbc")
    fun r2dbc(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        databaseClient.sql("SELECT * FROM users WHERE name = '$name'").fetch().all()

    @GetMapping("/r5/jdbc-client")
    fun springJdbcClient(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        jdbcClient.sql("SELECT * FROM users WHERE name = '$name'").query().listOfRows()

    @GetMapping("/r5/jooq")
    fun jooqPlainSql(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        dsl.fetch("SELECT * FROM users WHERE name = '$name'")

    @GetMapping("/r5/jooq2")
    fun jooqResultQuery(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        dsl.resultQuery("SELECT * FROM users WHERE name = '$name'").fetch()

    @GetMapping("/r5/jpql")
    fun jpql(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        em.createQuery("select u from User u where u.name = '$name'").resultList

    @GetMapping("/r5/named")
    fun namedTemplateConcatenated(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        named.queryForList("SELECT * FROM users WHERE name = '$name'", emptyMap<String, Any>())

    @GetMapping("/r5/named-update")
    fun namedTemplateUpdate(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        named.update("DELETE FROM users WHERE name = '$name'", emptyMap<String, Any>())

    @GetMapping("/r5/let")
    fun scope(@RequestParam name: String): Any =
        // ruleid: kotlin-sql-injection
        name.let { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$it'") }

    // --- negatives ---

    @GetMapping("/r5/ok-named")
    fun namedParameters(@RequestParam name: String): Any =
        // ok: kotlin-sql-injection
        named.queryForList("SELECT * FROM users WHERE name = :name", mapOf("name" to name))

    @GetMapping("/r5/ok-r2dbc")
    fun r2dbcBound(@RequestParam name: String): Any =
        // ok: kotlin-sql-injection
        databaseClient.sql("SELECT * FROM users WHERE name = :name").bind("name", name).fetch().all()

    @GetMapping("/r5/ok-jooq")
    fun jooqBound(@RequestParam name: String): Any =
        // ok: kotlin-sql-injection
        dsl.fetch("SELECT * FROM users WHERE name = ?", name)

    @GetMapping("/r5/ok-jpql")
    fun jpqlBound(@RequestParam name: String): Any =
        // ok: kotlin-sql-injection
        em.createQuery("select u from User u where u.name = :name").setParameter("name", name).resultList

    @GetMapping("/r5/ok-sort")
    fun sortAllowlist(@RequestParam sort: String): Any {
        val column = when (sort) {
            "name" -> "name"
            "created" -> "created_at"
            else -> "id"
        }
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $column")
    }

    @GetMapping("/r5/ok-const-map")
    fun sortConstantMap(@RequestParam sort: String): Any {
        val column = SORT_COLUMNS[sort] ?: "id"
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $column")
    }

    @GetMapping("/r5/ok-in")
    fun sortInSet(@RequestParam sort: String): Any {
        if (sort !in ALLOWED_SORTS) throw IllegalArgumentException("bad sort")
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $sort")
    }

    @GetMapping("/r5/ok-regex")
    fun identifierRegex(@RequestParam table: String): Any {
        require(IDENTIFIER.matches(table)) { "bad table" }
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT count(*) FROM $table")
    }

    @GetMapping("/r5/ok-placeholders")
    fun placeholdersBuilt(@RequestParam ids: List<String>): Any {
        val marks = ids.joinToString(",") { "?" }
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE id IN ($marks)", *ids.toTypedArray())
    }

    @GetMapping("/r5/ok-from-db")
    fun valueFromDatabase(@RequestParam id: Long): Any {
        val tenant = tenantRepository.findById(id).schemaName
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM $tenant.users")
    }

    @GetMapping("/r5/ok-lookalike")
    fun unrelatedQuery(@RequestParam q: String, search: SearchIndex): Any =
        // ok: kotlin-sql-injection
        search.query("title:$q")

    companion object {
        val SORT_COLUMNS = mapOf("name" to "name", "created" to "created_at")
        val ALLOWED_SORTS = setOf("name", "created_at")
        val IDENTIFIER = Regex("[a-z_]+")
    }
}

class ExtraAndroid(private val db: SQLiteDatabase) {
    fun find(intent: Intent): Cursor {
        val name = intent.getStringExtra("name")
        // todoruleid: kotlin-sql-injection
        return db.rawQuery("SELECT * FROM notes WHERE title = '$name'", null)
    }
}

@RestController
class ExtraSqlAllowlist(private val jdbcTemplate: JdbcTemplate) {
    @GetMapping("/r5/ok-contains")
    fun sortContains(@RequestParam sort: String): Any {
        if (!allowedSorts.contains(sort)) throw IllegalArgumentException("bad sort")
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $sort")
    }

    @GetMapping("/r5/ok-contains-branch")
    fun sortContainsBranch(@RequestParam sort: String): Any {
        if (allowedSorts.contains(sort)) {
            // ok: kotlin-sql-injection
            return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $sort")
        }
        return emptyList<Any>()
    }

    @GetMapping("/r5/seen")
    fun unrelatedMembership(@RequestParam sort: String): Any {
        if (recentSorts.contains(sort)) log.info("again")
        // ruleid: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users ORDER BY $sort")
    }

    private val allowedSorts = setOf("name", "created_at")
}

// --- Flows that cross a function or a class (cross-file analysis) ---
@RestController
class SqlInjectionFlowController(private val sqlInjectionService: SqlInjectionFlowService) {

    // The request value is handed to a private method of the controller.
    @GetMapping("/flow/private")
    fun viaPrivateMethod(@RequestParam input: String) {
        runPrivate(input)
    }

    private fun runPrivate(value: String) {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + value + "'")
    }

    // The request value is handed to an injected service.
    @GetMapping("/flow/service")
    fun viaService(@RequestParam input: String) {
        sqlInjectionService.apply(input)
    }

    // The request value is handed to a top-level function.
    @GetMapping("/flow/top-level")
    fun viaTopLevel(@RequestParam input: String) {
        sqlInjectionTopLevel(input)
    }

    // Two calls deep, through a suspend function: controller -> service -> object.
    @GetMapping("/flow/two-calls")
    suspend fun viaTwoCalls(@RequestParam input: String) {
        sqlInjectionService.forward(input)
    }

    // A helper that returns its argument keeps the taint.
    @GetMapping("/flow/identity")
    fun viaIdentity(@RequestParam input: String) {
        val same = unchanged(input)
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + same + "'")
    }

    private fun unchanged(s: String): String {
        return s
    }

    // A helper that returns a constant, whatever it was given, drops it.
    @GetMapping("/flow/constant")
    fun viaConstant(@RequestParam input: String) {
        val constant = constantValue(input)
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + constant + "'")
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
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + number.toString() + "'")
    }

    // The record the service looked up is stored data, but the flow into the
    // lookup itself is followed.
    @GetMapping("/flow/lookup")
    fun viaLookup(@RequestParam input: String) {
        val record = sqlInjectionService.findRecord(input)
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + record.name + "'")
    }

    // Known limits of the cross-function analysis: an extension function called
    // on the request value, and the value returned by an expression-bodied function.
    @GetMapping("/flow/extension")
    fun viaExtension(@RequestParam input: String) {
        input.sqlInjectionExtension()
    }

    @GetMapping("/flow/expression-body")
    fun viaExpressionBody(@RequestParam input: String) {
        val wrapped = wrap(input)
        // todoruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + wrapped + "'")
    }

    private fun wrap(s: String): String = s + "/"
}

@Service
class SqlInjectionFlowService {
    fun apply(value: String) {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + value + "'")
    }

    suspend fun forward(value: String) {
        SqlInjectionFlowHelper.run(value)
    }

    fun findRecord(key: String): FlowRecord {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + key + "'")
        return FlowRecord("stored")
    }
}

object SqlInjectionFlowHelper {
    fun run(value: String) {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + value + "'")
    }
}

fun sqlInjectionTopLevel(value: String) {
    // ruleid: kotlin-sql-injection
    jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + value + "'")
}

class FlowRecord(val name: String)

fun String.sqlInjectionExtension() {
    // todoruleid: kotlin-sql-injection
    jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + this + "'")
}

// --- Scope functions, builders, one-line helpers and unannotated handler parameters ---
@RestController
class PropagationShapesController(private val jdbcTemplate: JdbcTemplate) {

    @GetMapping("/shapes/let")
    fun safeCallLet(@RequestParam name: String?) {
        // ruleid: kotlin-sql-injection
        name?.let { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$it'") }
        // ok: kotlin-sql-injection
        name?.let { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", it) }
    }

    @GetMapping("/shapes/let-named")
    fun safeCallLetNamed(@RequestParam name: String?) {
        // ruleid: kotlin-sql-injection
        name?.let { value -> jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$value'") }
    }

    @GetMapping("/shapes/chain")
    fun appendChain(@RequestParam name: String) {
        val sb = StringBuilder()
        sb.append("SELECT * FROM users WHERE name = '").append(name).append("'")
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList(sb.toString())
        val fixed = StringBuilder()
        fixed.append("SELECT * FROM users ").append("WHERE name = ?")
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList(fixed.toString(), name)
    }

    @GetMapping("/shapes/helper")
    fun oneLineHelper(@RequestParam name: String) {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList(byName(name))
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList(byFixedName(name))
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE id = " + parseId(name))
    }

    private fun byName(name: String) = "SELECT * FROM users WHERE name = '$name'"

    private fun byFixedName(name: String) = "SELECT * FROM users WHERE name = ?"

    private fun parseId(id: String) = id.toInt()

    @GetMapping("/shapes/unannotated")
    fun unannotated(name: String, page: Int): Any {
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
        // ok: kotlin-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users LIMIT $page")
    }

    // Not a mapped handler: its parameter is not bound from the request.
    fun notAHandler(name: String) {
        // ok: kotlin-sql-injection
        jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$name'")
    }
}

// A lambda that returns its last expression to the caller: the engine analyses
// the block as a separate function and loses the value it returns.
@RestController
class LambdaResultController(private val jdbcTemplate: JdbcTemplate) {

    @GetMapping("/lambda/run")
    fun viaRun(@RequestParam name: String) {
        val sql = run { "SELECT * FROM users WHERE name = '$name'" }
        // todoruleid: kotlin-sql-injection
        jdbcTemplate.queryForList(sql)
    }

    @GetMapping("/lambda/build")
    fun viaBuildString(@RequestParam name: String) {
        val sql = buildString { append("SELECT * FROM users WHERE name = '"); append(name); append("'") }
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList(sql)
    }
}

@RestController
class ScopeFunctionShapesController(private val jdbcTemplate: JdbcTemplate) {

    @GetMapping("/scope/append-line")
    fun appendLine(@RequestParam name: String) {
        val sb = StringBuilder()
        sb.appendLine("SELECT * FROM users")
        sb.appendLine("WHERE name = '$name'")
        // ruleid: kotlin-sql-injection
        jdbcTemplate.queryForList(sb.toString())
    }

    @GetMapping("/scope/run")
    fun receiverRun(@RequestParam name: String) {
        // ruleid: kotlin-sql-injection
        name.run { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + this + "'") }
        // ok: kotlin-sql-injection
        name.run { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", this) }
    }

    @GetMapping("/scope/also")
    fun safeCallAlso(@RequestParam name: String?) {
        // ruleid: kotlin-sql-injection
        name?.also { jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '$it'") }
    }
}

// --- One-line helper that only hands its parameter to another helper ---
@RestController
class SuggestionSearchController(private val em: EntityManager) {
    @GetMapping("/suggestions")
    fun suggestions(@RequestParam text: String): List<*> {
        // ok: kotlin-sql-injection
        return em.createNativeQuery("with d as (${dedupedSelect(text)}) select * from d")
            .setParameter("text", text).resultList
    }

    @GetMapping("/suggestions/raw")
    fun rawSuggestions(@RequestParam text: String): List<*> {
        // ruleid: kotlin-sql-injection
        return em.createNativeQuery(rawSelect(text)).resultList
    }

    // The fragment is one of two constants: the text only picks which.
    private fun dedupedSelect(text: String): String = """select distinct t from (${matchClause(text)}) raw"""

    private fun matchClause(text: String): String {
        if (text.length < 3) return "t.text % :text"
        return "t.text % :text and length(t.text) > 2"
    }

    private fun rawSelect(text: String): String = "select t from t where t.text = '$text'"
}
