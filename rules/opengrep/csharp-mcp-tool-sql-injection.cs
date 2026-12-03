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

// ---- Adversarial cases ----
public class Adv5McpToolSqlInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  [McpServerTool]
  public object Adv5McpSql1(string table) {
    // ruleid: csharp-mcp-tool-sql-injection
    return new SqlCommand("SELECT * FROM " + table, _conn).ExecuteScalar(); }
  [McpServerTool]
  public object Adv5McpSql2(string name) {
    // ok: csharp-mcp-tool-sql-injection
    var cmd = new SqlCommand("SELECT * FROM users WHERE name = @n", _conn); cmd.Parameters.AddWithValue("@n", name); return cmd.ExecuteScalar(); }
  [McpServerTool]
  public object Adv5McpSql3(int id) {
    // ok: csharp-mcp-tool-sql-injection
    return new SqlCommand("SELECT * FROM users WHERE id = " + id, _conn).ExecuteScalar(); }
}
