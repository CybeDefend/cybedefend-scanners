// Annotated test file for csharp-mcp-tool-sql-injection. Deliberately vulnerable: do not run.
using System.ComponentModel;
using Dapper;
using Microsoft.Data.SqlClient;
using Microsoft.EntityFrameworkCore;
using ModelContextProtocol.Server;

[McpServerToolType]
public class DbTools
{
    private readonly SqlConnection connection;
    private readonly AppDbContext db;
    private static readonly HashSet<string> Tables = new() { "users", "orders" };

    public DbTools(SqlConnection connection, AppDbContext db)
    {
        this.connection = connection;
        this.db = db;
    }

    [McpServerTool, Description("Run a query")]
    public async Task<string> Query(string sql)
    {
        // ruleid: csharp-mcp-tool-sql-injection
        var rows = await connection.QueryAsync(sql);
        return rows.ToString();
    }

    [McpServerTool, Description("Find a user")]
    public string FindUser(string email)
    {
        // ruleid: csharp-mcp-tool-sql-injection
        using var cmd = new SqlCommand("SELECT * FROM users WHERE email = '" + email + "'", connection);
        return cmd.ExecuteScalar()?.ToString();
    }

    [McpServerTool, Description("Delete rows")]
    public int Purge(string table)
    {
        // ruleid: csharp-mcp-tool-sql-injection
        return db.Database.ExecuteSqlRaw($"DELETE FROM {table}");
    }

    [McpServerTool, Description("Find a user, bound")]
    public string FindUserBound(string email)
    {
        // ok: csharp-mcp-tool-sql-injection
        using var cmd = new SqlCommand("SELECT * FROM users WHERE email = @email", connection);
        cmd.Parameters.AddWithValue("@email", email);
        return cmd.ExecuteScalar()?.ToString();
    }

    [McpServerTool, Description("Count rows")]
    public int Count(string table)
    {
        if (!Tables.Contains(table))
        {
            throw new ArgumentException("unknown table");
        }
        // ok: csharp-mcp-tool-sql-injection
        return connection.ExecuteScalar<int>("SELECT count(*) FROM " + table);
    }

    [McpServerTool, Description("Recent events")]
    public string Recent(int limit)
    {
        // ok: csharp-mcp-tool-sql-injection
        return connection.Query("SELECT TOP " + limit + " * FROM events").ToString();
    }

    public string NotATool(string sql)
    {
        // ok: csharp-mcp-tool-sql-injection
        return connection.Query(sql).ToString();
    }
}
