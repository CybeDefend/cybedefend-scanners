// Annotated test file for kotlin-mcp-tool-sql-injection. Deliberately vulnerable: do not run.
package demo

import io.modelcontextprotocol.kotlin.sdk.server.Server
import io.modelcontextprotocol.kotlin.sdk.types.CallToolResult
import io.modelcontextprotocol.kotlin.sdk.types.TextContent
import java.sql.Connection
import kotlinx.serialization.json.jsonPrimitive
import org.springframework.ai.tool.annotation.Tool
import org.springframework.jdbc.core.JdbcTemplate

val TABLES = setOf("users", "orders")

fun Server.registerDbTools(connection: Connection) {
    addTool(name = "query", description = "Run a query") { request ->
        val sql = request.arguments?.get("sql")?.jsonPrimitive?.content ?: ""
        // ruleid: kotlin-mcp-tool-sql-injection
        val rs = connection.createStatement().executeQuery(sql)
        CallToolResult(content = listOf(TextContent(rs.toString())))
    }

    addTool(name = "find", description = "Find a user") { request ->
        val email = request.arguments?.get("email")?.jsonPrimitive?.content ?: ""
        // ok: kotlin-mcp-tool-sql-injection
        val ps = connection.prepareStatement("SELECT * FROM users WHERE email = ?")
        ps.setString(1, email)
        CallToolResult(content = listOf(TextContent("ok")))
    }
}

class DbTools(private val jdbcTemplate: JdbcTemplate) {
    @Tool(description = "Find a user")
    fun findUser(email: String): List<Map<String, Any>> {
        // ruleid: kotlin-mcp-tool-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE email = '$email'")
    }

    @Tool(description = "Find a user, bound")
    fun findUserBound(email: String): List<Map<String, Any>> {
        // ok: kotlin-mcp-tool-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE email = ?", email)
    }

    @Tool(description = "Count rows")
    fun count(table: String): Int? {
        require(table in TABLES)
        // ok: kotlin-mcp-tool-sql-injection
        return jdbcTemplate.queryForObject("SELECT count(*) FROM $table", Int::class.java)
    }

    @Tool(description = "Recent events")
    fun recent(limit: Int): List<Map<String, Any>> {
        // ok: kotlin-mcp-tool-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM events LIMIT $limit")
    }

    fun notATool(sql: String): List<Map<String, Any>> {
        // ok: kotlin-mcp-tool-sql-injection
        return jdbcTemplate.queryForList(sql)
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
fun Server.registerMcpToolSqlInjectionFlowTools() {
    addTool(name = "flow", description = "Cross-function flow") { request ->
        val input = request.arguments?.get("input")?.jsonPrimitive?.content ?: ""
        // The tool argument is handed to a top-level function and to another class.
        mcpToolSqlInjectionInner(input)
        McpToolSqlInjectionFlowWorker.run(input)
        val constant = mcpToolSqlInjectionConstant(input)
        // ok: kotlin-mcp-tool-sql-injection
        connection.createStatement().executeQuery(constant)
        CallToolResult(content = listOf(TextContent("done")))
    }
}

fun mcpToolSqlInjectionInner(value: String) {
    // ruleid: kotlin-mcp-tool-sql-injection
    connection.createStatement().executeQuery(value)
}

fun mcpToolSqlInjectionConstant(s: String): String {
    return "fixed"
}

object McpToolSqlInjectionFlowWorker {
    fun run(value: String) {
        // ruleid: kotlin-mcp-tool-sql-injection
        connection.createStatement().executeQuery(value)
    }
}
