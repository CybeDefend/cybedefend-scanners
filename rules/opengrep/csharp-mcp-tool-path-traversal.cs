// Annotated test file for csharp-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
using System.ComponentModel;
using System.IO;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class FileTools
{
    private static readonly string Root = Path.GetFullPath("/srv/workspace");

    [McpServerTool, Description("Read a file")]
    public static string ReadFile(string path)
    {
        // ruleid: csharp-mcp-tool-path-traversal
        return File.ReadAllText(path);
    }

    [McpServerTool, Description("Write a file")]
    public static async Task<string> WriteFile(string name, string content)
    {
        var target = Path.Combine(Root, name);
        // ruleid: csharp-mcp-tool-path-traversal
        await File.WriteAllTextAsync(target, content);
        return "ok";
    }

    [McpServerTool, Description("List a folder")]
    public static string[] List(string folder)
    {
        // ruleid: csharp-mcp-tool-path-traversal
        return Directory.GetFiles(Path.Combine(Root, folder));
    }

    [McpServerTool, Description("Read a workspace file")]
    public static string ReadConfined(string name)
    {
        var full = Path.GetFullPath(Path.Combine(Root, name));
        if (!full.StartsWith(Root + Path.DirectorySeparatorChar))
        {
            throw new UnauthorizedAccessException("outside the workspace");
        }
        // ok: csharp-mcp-tool-path-traversal
        return File.ReadAllText(full);
    }

    [McpServerTool, Description("Read by file name")]
    public static string ReadName(string name)
    {
        // ok: csharp-mcp-tool-path-traversal
        return File.ReadAllText(Path.Combine(Root, Path.GetFileName(name)));
    }

    [McpServerTool, Description("Read a validated file")]
    public static string ReadValidated(string name)
    {
        var safe = ValidatePath(name);
        // ok: csharp-mcp-tool-path-traversal
        return File.ReadAllText(safe);
    }

    [McpServerTool, Description("Read a page")]
    public static string Page(int number)
    {
        // ok: csharp-mcp-tool-path-traversal
        return File.ReadAllText(Path.Combine(Root, $"page-{number}.md"));
    }

    public static string NotATool(string path)
    {
        // ok: csharp-mcp-tool-path-traversal
        return File.ReadAllText(path);
    }

    private static string ValidatePath(string name) => Root;
}

public static class LowLevel
{
    public static void Configure(IMcpServerBuilder builder)
    {
        builder.WithCallToolHandler(async (request, cancellationToken) =>
        {
            var path = request.Params?.Arguments?["path"].GetString();
            // ruleid: csharp-mcp-tool-path-traversal
            var text = await File.ReadAllTextAsync(path!, cancellationToken);
            return new CallToolResult();
        });
    }
}

// ---- Adversarial cases ----
public class Adv5McpToolPathTraversalController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  [McpServerTool]
  public string Adv5McpPath1(string path) {
    // ruleid: csharp-mcp-tool-path-traversal
    return File.ReadAllText(path); }
  [McpServerTool]
  public string Adv5McpPath2(string name) {
    // ok: csharp-mcp-tool-path-traversal
    return File.ReadAllText(Path.Combine("/srv/docs", Path.GetFileName(name))); }
  [McpServerTool]
  public string Adv5McpPath3(string name) {
    var root = Path.GetFullPath("/srv/docs"); var full = Path.GetFullPath(Path.Combine(root, name));
    if (!full.StartsWith(root + Path.DirectorySeparatorChar)) throw new UnauthorizedAccessException();
    // ok: csharp-mcp-tool-path-traversal
    return File.ReadAllText(full); }
  [McpServerTool]
  public void Adv5McpPath4(string name, string content) {
    // ruleid: csharp-mcp-tool-path-traversal
    File.WriteAllText(Path.Combine("/srv/docs", name), content); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
[McpServerToolType]
public static class McpToolPathTraversalFlowTools
{
    // The tool argument is handed to another method of the class.
    [McpServerTool, Description("Cross-method flow")]
    public static string ViaMethod(string input)
    {
        return Inner(input);
    }

    private static string Inner(string value)
    {
        // ruleid: csharp-mcp-tool-path-traversal
        var text = File.ReadAllText(value);
        return "done";
    }

    // The tool argument is handed to another class.
    [McpServerTool, Description("Cross-class flow")]
    public static string ViaClass(string input)
    {
        return McpToolPathTraversalWorker.Run(input);
    }

    // A helper that returns a constant drops the tool argument.
    [McpServerTool, Description("Constant helper")]
    public static string ViaConstant(string input)
    {
        var constant = Constant(input);
        // ok: csharp-mcp-tool-path-traversal
        var text = File.ReadAllText(constant);
        return "done";
    }

    private static string Constant(string s)
    {
        return "fixed";
    }
}

public static class McpToolPathTraversalWorker
{
    public static string Run(string value)
    {
        // ruleid: csharp-mcp-tool-path-traversal
        var text = File.ReadAllText(value);
        return "done";
    }
}
