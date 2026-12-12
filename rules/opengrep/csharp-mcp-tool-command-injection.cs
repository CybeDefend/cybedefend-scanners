// Annotated test file for csharp-mcp-tool-command-injection. Deliberately vulnerable: do not run.
using System.ComponentModel;
using System.Diagnostics;
using Microsoft.SemanticKernel;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class ShellTools
{
    private static readonly HashSet<string> Services = new() { "nginx", "redis" };

    [McpServerTool, Description("Run a shell command")]
    public static string Run(string command)
    {
        // ruleid: csharp-mcp-tool-command-injection
        var psi = new ProcessStartInfo("bash", "-c \"" + command + "\"");
        using var p = Process.Start(psi);
        return p!.StandardOutput.ReadToEnd();
    }

    [McpServerTool(Name = "open"), Description("Open a program")]
    public static string Open(string program)
    {
        // ruleid: csharp-mcp-tool-command-injection
        Process.Start(program);
        return "started";
    }

    [McpServerTool, Description("Show the git log of a branch")]
    public static string GitLog(string branch)
    {
        // ruleid: csharp-mcp-tool-command-injection
        var psi = new ProcessStartInfo { FileName = "git", Arguments = $"log {branch}" };
        return psi.FileName;
    }

    [McpServerTool, Description("Show the git log, safely")]
    public static string GitLogSafe(string branch)
    {
        var psi = new ProcessStartInfo("git");
        // The value is one item of ArgumentList: no shell, no splitting.
        // ok: csharp-mcp-tool-command-injection
        psi.ArgumentList.Add(branch);
        return psi.FileName;
    }

    [McpServerTool, Description("Restart a service")]
    public static string Restart(string service)
    {
        if (!Services.Contains(service))
        {
            throw new ArgumentException("unknown service");
        }
        // ok: csharp-mcp-tool-command-injection
        Process.Start("systemctl", "restart " + service);
        return "ok";
    }

    [McpServerTool, Description("Tail the log")]
    public static string Tail(int lines)
    {
        // ok: csharp-mcp-tool-command-injection
        Process.Start("tail", $"-n {lines} /var/log/app.log");
        return "ok";
    }

    public static void NotATool(string command)
    {
        // ok: csharp-mcp-tool-command-injection
        Process.Start(command);
    }
}

public class KernelTools
{
    [KernelFunction("run_script"), Description("Run a script")]
    public string RunScript(string script)
    {
        // ruleid: csharp-mcp-tool-command-injection
        Process.Start("powershell", "-Command " + script);
        return "ok";
    }
}

// ---- Adversarial cases ----
public class Adv5McpToolCommandInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  [McpServerTool]
  public string Adv5McpCmd1(string command) {
    // ruleid: csharp-mcp-tool-command-injection
    return Process.Start("sh", "-c " + command).StandardOutput.ReadToEnd(); }
  [McpServerTool(Name = "run")]
  public string Adv5McpCmd2(string tool, int count) {
    if (!AllowedTools.Contains(tool)) throw new ArgumentException("tool");
    // ok: csharp-mcp-tool-command-injection
    return Process.Start(tool, "--count " + count).StandardOutput.ReadToEnd(); }
  [McpServerTool]
  public string Adv5McpCmd3(string tool) {
    if (tool == null || !AllowedTools.Contains(tool)) throw new ArgumentException("tool");
    // ok: csharp-mcp-tool-command-injection
    return Process.Start(tool).StandardOutput.ReadToEnd(); }
  [McpServerTool]
  public string Adv5McpCmd4(string args) {
    // ruleid: csharp-mcp-tool-command-injection
    var psi = new ProcessStartInfo { FileName = "git", Arguments = args };
    return Process.Start(psi).StandardOutput.ReadToEnd(); }
  public string Adv5NotATool(string command) {
    // ok: csharp-mcp-tool-command-injection
    return Process.Start("sh", "-c " + command).StandardOutput.ReadToEnd(); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
[McpServerToolType]
public static class McpToolCommandInjectionFlowTools
{
    // The tool argument is handed to another method of the class.
    [McpServerTool, Description("Cross-method flow")]
    public static string ViaMethod(string input)
    {
        return Inner(input);
    }

    private static string Inner(string value)
    {
        // ruleid: csharp-mcp-tool-command-injection
        var psi = new ProcessStartInfo("bash", "-c \"" + value + "\"");
        return "done";
    }

    // The tool argument is handed to another class.
    [McpServerTool, Description("Cross-class flow")]
    public static string ViaClass(string input)
    {
        return McpToolCommandInjectionWorker.Run(input);
    }

    // A helper that returns a constant drops the tool argument.
    [McpServerTool, Description("Constant helper")]
    public static string ViaConstant(string input)
    {
        var constant = Constant(input);
        // ok: csharp-mcp-tool-command-injection
        var psi = new ProcessStartInfo("bash", "-c \"" + constant + "\"");
        return "done";
    }

    private static string Constant(string s)
    {
        return "fixed";
    }
}

public static class McpToolCommandInjectionWorker
{
    public static string Run(string value)
    {
        // ruleid: csharp-mcp-tool-command-injection
        var psi = new ProcessStartInfo("bash", "-c \"" + value + "\"");
        return "done";
    }
}
