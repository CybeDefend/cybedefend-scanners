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
