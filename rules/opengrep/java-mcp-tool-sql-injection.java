// Annotated test file for java-mcp-tool-sql-injection. Deliberately vulnerable: do not run.
package demo;

import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.spec.McpSchema;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.ai.tool.annotation.Tool;
import org.springframework.jdbc.core.JdbcTemplate;

public class DbTools {
    private final JdbcTemplate jdbcTemplate;
    private final Connection connection;
    private static final Set<String> TABLES = Set.of("users", "orders");

    DbTools(JdbcTemplate jdbcTemplate, Connection connection) {
        this.jdbcTemplate = jdbcTemplate;
        this.connection = connection;
    }

    McpServerFeatures.SyncToolSpecification query() {
        return McpServerFeatures.SyncToolSpecification.builder()
            .tool(McpSchema.Tool.builder().name("query").build())
            .callHandler((exchange, request) -> {
                String sql = (String) request.arguments().get("sql");
                // ruleid: java-mcp-tool-sql-injection
                List<Map<String, Object>> rows = jdbcTemplate.queryForList(sql);
                return null;
            })
            .build();
    }

    @Tool(description = "Find a user")
    public String findUser(String email) throws Exception {
        Statement st = connection.createStatement();
        // ruleid: java-mcp-tool-sql-injection
        st.executeQuery("SELECT * FROM users WHERE email = '" + email + "'");
        return "ok";
    }

    @Tool(description = "Delete rows")
    public String purge(String table) throws Exception {
        // ruleid: java-mcp-tool-sql-injection
        PreparedStatement ps = connection.prepareStatement(String.format("DELETE FROM %s", table));
        return "ok";
    }

    @Tool(description = "Find a user, bound")
    public List<Map<String, Object>> findUserBound(String email) {
        // ok: java-mcp-tool-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM users WHERE email = ?", email);
    }

    @Tool(description = "Count rows")
    public Integer count(String table) {
        if (!TABLES.contains(table)) {
            throw new IllegalArgumentException("unknown table");
        }
        // ok: java-mcp-tool-sql-injection
        return jdbcTemplate.queryForObject("SELECT count(*) FROM " + table, Integer.class);
    }

    @Tool(description = "Recent events")
    public List<Map<String, Object>> recent(int limit) {
        // ok: java-mcp-tool-sql-injection
        return jdbcTemplate.queryForList("SELECT * FROM events LIMIT " + limit);
    }

    public List<Map<String, Object>> notATool(String sql) {
        // ok: java-mcp-tool-sql-injection
        return jdbcTemplate.queryForList(sql);
    }
}
