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
