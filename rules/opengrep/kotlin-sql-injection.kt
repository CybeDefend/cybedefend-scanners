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
