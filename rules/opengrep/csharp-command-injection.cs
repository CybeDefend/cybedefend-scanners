// Annotated test file for csharp-command-injection. Deliberately vulnerable: do not run.
using System.Diagnostics;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class ToolsController : ControllerBase
    {
        [HttpGet("ping")]
        public IActionResult Ping(string host)
        {
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + host);
            return Ok();
        }

        [HttpGet("run")]
        public IActionResult Run([FromQuery] string tool)
        {
            // ruleid: csharp-command-injection
            Process.Start(tool);
            return Ok();
        }

        [HttpPost("convert")]
        public IActionResult Convert([FromForm] string options)
        {
            var psi = new ProcessStartInfo
            {
                FileName = "/usr/bin/convert",
                // ruleid: csharp-command-injection
                Arguments = "input.png " + options + " output.png",
                UseShellExecute = false,
            };
            Process.Start(psi);
            return Ok();
        }

        public IActionResult Bash()
        {
            string name = Request.Query["name"];
            // ruleid: csharp-command-injection
            var psi = new ProcessStartInfo("/bin/bash", $"-c \"ls {name}\"");
            Process.Start(psi);
            return Ok();
        }

        public IActionResult Assigned(string script)
        {
            var psi = new ProcessStartInfo();
            // ruleid: csharp-command-injection
            psi.FileName = script;
            Process.Start(psi);
            return Ok();
        }

        public IActionResult ArgumentList(string host)
        {
            var psi = new ProcessStartInfo("ping") { UseShellExecute = false };
            psi.ArgumentList.Add("-c");
            psi.ArgumentList.Add("1");
            // Each value is its own argument; no shell parses it.
            // ok: csharp-command-injection
            psi.ArgumentList.Add(host);
            // ok: csharp-command-injection
            Process.Start(psi);
            return Ok();
        }

        public IActionResult Constant()
        {
            // ok: csharp-command-injection
            Process.Start("cmd.exe", "/c dir C:\\logs");
            return Ok();
        }

        public IActionResult Numeric(int count)
        {
            // ok: csharp-command-injection
            Process.Start("ping", "-n " + count + " localhost");
            return Ok();
        }
    }

    public class Maintenance
    {
        public void Backup(string dir)
        {
            // Not request data: the directory comes from configuration.
            // ok: csharp-command-injection
            Process.Start("tar", "-czf backup.tgz " + dir);
        }
    }

    public static class Api
    {
        public static void Map(WebApplication app)
        {
            app.MapGet("/exec", (string cmd) =>
            {
                // ruleid: csharp-command-injection
                Process.Start("sh", "-c " + cmd);
                return "ok";
            });
        }
    }

    public static class ConvertFunction
    {
        [FunctionName("Convert")]
        public static IActionResult Run([HttpTrigger(AuthorizationLevel.Function, "get")] HttpRequest req, ILogger log)
        {
            string format = req.Query["format"];
            // ruleid: csharp-command-injection
            Process.Start("/bin/sh", "-c \"convert in.png out." + format + "\"");
            // ok: csharp-command-injection
            Process.Start(new ProcessStartInfo("convert") { ArgumentList = { "in.png", "out.png" } });
            return new OkResult();
        }
    }
}
