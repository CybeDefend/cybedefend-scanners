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

        public IActionResult AppendedArguments(string options)
        {
            var psi = new ProcessStartInfo("/usr/bin/ffmpeg") { UseShellExecute = false };
            psi.Arguments = "-i input.mkv";
            // ruleid: csharp-command-injection
            psi.Arguments += " " + options;
            Process.Start(psi);
            return Ok();
        }

        public async Task<IActionResult> CliWrapString(string repo)
        {
            // ruleid: csharp-command-injection
            await Cli.Wrap("git").WithArguments("clone " + repo).ExecuteAsync();
            return Ok();
        }

        public async Task<IActionResult> CliWrapArray(string repo)
        {
            // ok: csharp-command-injection
            await Cli.Wrap("git").WithArguments(new[] { "clone", "--", repo }).ExecuteAsync();
            return Ok();
        }

        public async Task<IActionResult> CliWrapTool(string tool)
        {
            // ruleid: csharp-command-injection
            await Cli.Wrap(tool).ExecuteAsync();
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

// ---- Adversarial cases ----
public class Adv5CommandInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  [HttpGet] public IActionResult Adv5Cmd1(string host) {
    // ruleid: csharp-command-injection
    Process.Start("ping", "-c 1 " + host); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd2(string host) {
    // ruleid: csharp-command-injection
    var psi = new ProcessStartInfo("cmd.exe", "/c ping " + host); Process.Start(psi); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd3(string host) {
    // ruleid: csharp-command-injection
    var p = new Process(); p.StartInfo.FileName = "/bin/sh"; p.StartInfo.Arguments = "-c \"ping " + host + "\""; p.Start(); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd4(string host) {
    // ok: csharp-command-injection
    var psi = new ProcessStartInfo("ping"); psi.ArgumentList.Add("-c"); psi.ArgumentList.Add("1"); psi.ArgumentList.Add(host); Process.Start(psi); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd5(int count) {
    // ok: csharp-command-injection
    Process.Start("ping", "-c " + count + " localhost"); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd6(string host) {
    if (!System.Net.IPAddress.TryParse(host, out var ip)) return BadRequest();
    // ok: csharp-command-injection
    Process.Start("ping", "-c 1 " + ip); return Ok(); }
  [HttpGet] public IActionResult Adv5Cmd7(string tool) {
    // ruleid: csharp-command-injection
    var psi = new ProcessStartInfo { FileName = tool, UseShellExecute = true }; Process.Start(psi); return Ok(); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class CommandInjectionFlowController : Controller
    {
        private readonly ICommandInjectionService _commandInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + value);
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _commandInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _commandInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + same);
            return Ok();
        }

        private static string Unchanged(string s)
        {
            return s;
        }

        // A helper that returns a constant, whatever it was given, drops it.
        public IActionResult ViaConstant(string input)
        {
            var constant = Constant(input);
            // ok: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + constant);
            return Ok();
        }

        private static string Constant(string s)
        {
            return "fixed";
        }

        // The called method converts the value to a number first.
        public IActionResult ViaParsed(string input)
        {
            RunParsed(input);
            return Ok();
        }

        private void RunParsed(string value)
        {
            var number = int.Parse(value);
            // ok: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + number);
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _commandInjectionService.FindRecord(input);
            // ok: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + record.Name);
            return Ok();
        }
    }

    public interface ICommandInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class CommandInjectionService : ICommandInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + value);
        }

        public void Forward(string value)
        {
            CommandInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + key);
            return new Record();
        }
    }

    public static class CommandInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-command-injection
            Process.Start("cmd.exe", "/c ping " + value);
        }
    }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
public class ObjectInitializerController : Controller
{
    public IActionResult Convert(string tool, string args)
    {
        // ruleid: csharp-command-injection
        var psi = new ProcessStartInfo(tool) { UseShellExecute = false, RedirectStandardOutput = true };
        // ruleid: csharp-command-injection
        var psi2 = new ProcessStartInfo("convert", args) { UseShellExecute = false };
        // ok: csharp-command-injection
        var psi3 = new ProcessStartInfo("convert", "-version") { UseShellExecute = false };
        return Ok();
    }
}

// --- A value kept in a field by a constructor and used by another method ---
// (jellyfin CVE-2023-48702: the path of the encoder goes into a validator
// object, whose method starts it). The engine does not follow a field set in
// a constructor into the other methods of the object.
public class EncoderPathController : Controller
{
    public IActionResult Update(string path)
    {
        var validator = new EncoderValidator(path);
        return Ok(validator.ValidateVersion());
    }

    public IActionResult ViaInterface(string path)
    {
        IEncoderProbe probe = new EncoderProbe();
        return Ok(probe.Probe(path));
    }
}

public class EncoderValidator
{
    private readonly string _encoderPath;

    public EncoderValidator(string encoderPath)
    {
        _encoderPath = encoderPath;
    }

    public bool ValidateVersion()
    {
        // todoruleid: csharp-command-injection
        Process.Start(_encoderPath, "-version");
        return true;
    }
}

public interface IEncoderProbe
{
    bool Probe(string path);
}

// The only implementation of the interface is followed.
public class EncoderProbe : IEncoderProbe
{
    public bool Probe(string path)
    {
        // ruleid: csharp-command-injection
        Process.Start(path, "-version");
        return true;
    }
}
