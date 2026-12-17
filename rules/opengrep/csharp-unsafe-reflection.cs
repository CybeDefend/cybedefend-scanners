// Annotated test file for csharp-unsafe-reflection. Deliberately vulnerable: do not run.
using System;
using System.Collections.Generic;
using System.Reflection;
using Microsoft.AspNetCore.Mvc;

public class PluginController : ControllerBase
{
    private static readonly Dictionary<string, Type> Handlers = new()
    {
        ["csv"] = typeof(CsvExporter),
        ["json"] = typeof(JsonExporter),
    };

    [HttpGet("export")]
    public IActionResult Export(string format)
    {
        // ruleid: csharp-unsafe-reflection
        var type = Type.GetType("MyApp.Exporters." + format + "Exporter");
        var exporter = Activator.CreateInstance(type);
        return Ok(exporter);
    }

    [HttpPost("load")]
    public IActionResult Load([FromForm] string assemblyPath)
    {
        // ruleid: csharp-unsafe-reflection
        var asm = Assembly.LoadFrom(assemblyPath);
        return Ok(asm.FullName);
    }

    [HttpGet("call")]
    public IActionResult Call([FromQuery] string action)
    {
        var svc = new ReportService();
        // ruleid: csharp-unsafe-reflection
        var m = svc.GetType().GetMethod(action);
        return Ok(m.Invoke(svc, null));
    }

    [HttpGet("create")]
    public IActionResult Create(string typeName)
    {
        // ruleid: csharp-unsafe-reflection
        var handle = Activator.CreateInstance("MyApp.Plugins", typeName);
        return Ok(handle.Unwrap());
    }

    [HttpGet("member")]
    public IActionResult Member()
    {
        string name = Request.Query["m"];
        // ruleid: csharp-unsafe-reflection
        var r = typeof(ReportService).InvokeMember(name, BindingFlags.InvokeMethod, null, new ReportService(), null);
        return Ok(r);
    }

    [HttpGet("mapped")]
    public IActionResult Mapped(string format)
    {
        if (!Handlers.TryGetValue(format, out var t)) return BadRequest();
        var t2 = Handlers[format];
        // ok: csharp-unsafe-reflection
        return Ok(Activator.CreateInstance(t2));
    }

    [HttpGet("constant")]
    public IActionResult Constant()
    {
        // ok: csharp-unsafe-reflection
        var type = Type.GetType("MyApp.Exporters.CsvExporter");
        // ok: csharp-unsafe-reflection
        var m = typeof(ReportService).GetMethod(nameof(ReportService.Run));
        return Ok(type.Name + m.Name);
    }

    [HttpGet("number")]
    public IActionResult Number(int id)
    {
        // ok: csharp-unsafe-reflection
        var type = Type.GetType("MyApp.Exporters.Exporter" + id);
        return Ok(type);
    }
}

public class Loader
{
    public Type Resolve(string configuredType)
    {
        // ok: csharp-unsafe-reflection
        return Type.GetType(configuredType);
    }
}

public class Factory : ControllerBase
{
    [HttpPost("build")]
    public IActionResult Build([FromBody] string label)
    {
        // ok: csharp-unsafe-reflection
        var w = Activator.CreateInstance(typeof(Widget), label);
        return Ok(w);
    }
}

// ---- Adversarial cases ----
public class Adv5UnsafeReflectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5RF1(string type) {
    // ruleid: csharp-unsafe-reflection
    var t = Type.GetType(type); return Ok(Activator.CreateInstance(t)); }
  public IActionResult Adv5RF2(string asm) {
    // ruleid: csharp-unsafe-reflection
    var a = System.Reflection.Assembly.LoadFrom(asm); return Ok(a.FullName); }
  public IActionResult Adv5RF3(string kind) {
    var t = kind switch { "a" => typeof(string), _ => typeof(int) }; return Ok(Activator.CreateInstance(t)); }
  // ok: csharp-unsafe-reflection
  // deserialization
}

// ---- Adversarial cases: type name read from a request document ----
public class Adv5UnsafeReflectionXmlController : Controller
{
  public IActionResult Adv5ImportEntities() {
    XmlDocument xmlDocument = new XmlDocument();
    xmlDocument.Load(HttpContext.Request.Body);
    foreach (XmlElement item in xmlDocument.SelectNodes("Entities/Entity")) {
      string typeName = item.GetAttribute("Type");
      // ruleid: csharp-unsafe-reflection
      var serializer = new XmlSerializer(Type.GetType(typeName));
    }
    return Ok(); }
  public IActionResult Adv5ImportFromOwnFile() {
    XmlDocument settings = new XmlDocument();
    settings.Load("App_Data/types.xml");
    foreach (XmlElement item in settings.SelectNodes("Types/Type")) {
      // ok: csharp-unsafe-reflection
      var serializer = new XmlSerializer(Type.GetType(item.GetAttribute("Name")));
    }
    return Ok(); }
}

public class LegacyPluginHandler
{
  public void Load(HttpRequest req, HttpResponse resp) {
    // a null assembly name: the type name alone selects the class
    // ruleid: csharp-unsafe-reflection
    var handle = Activator.CreateInstance(null, req.QueryString["type"]);
  }
  public void LoadFixed(HttpRequest req, HttpResponse resp) {
    // ok: csharp-unsafe-reflection
    var handle = Activator.CreateInstance(null, "Samples.Plugins.Default");
  }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class UnsafeReflectionFlowController : Controller
    {
        private readonly IUnsafeReflectionService _unsafeReflectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + value + "Exporter");
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _unsafeReflectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _unsafeReflectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + same + "Exporter");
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
            // ok: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + constant + "Exporter");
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
            // ok: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + number + "Exporter");
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _unsafeReflectionService.FindRecord(input);
            // ok: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + record.Name + "Exporter");
            return Ok();
        }
    }

    public interface IUnsafeReflectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class UnsafeReflectionService : IUnsafeReflectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + value + "Exporter");
        }

        public void Forward(string value)
        {
            UnsafeReflectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + key + "Exporter");
            return new Record();
        }
    }

    public static class UnsafeReflectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-unsafe-reflection
            var type = Type.GetType("MyApp.Exporters." + value + "Exporter");
        }
    }
}

// --- AssemblyLoadContext: the assembly is chosen by the request (CSLA CVE-2024-28698) ---
public class AssemblyLoadContextController : Controller
{
    public IActionResult Load(string assemblyName)
    {
        // ruleid: csharp-unsafe-reflection
        var asm = System.Runtime.Loader.AssemblyLoadContext.Default.LoadFromAssemblyPath(AppContext.BaseDirectory + assemblyName + ".dll");
        // ok: csharp-unsafe-reflection
        var known = System.Runtime.Loader.AssemblyLoadContext.Default.LoadFromAssemblyPath(AppContext.BaseDirectory + "Plugins.Core.dll");
        return Ok(asm.FullName + known.FullName);
    }
}

// --- A value stored in an array, read back at a constant index ---
public class ArrayHandOffController : Controller
{
    private static readonly Dictionary<string, string> KnownTypes = new() { ["csv"] = "MyApp.CsvExporter" };

    public IActionResult Create(string typeName)
    {
        var values = new string[5];
        values[2] = typeName;
        // ruleid: csharp-unsafe-reflection
        var t = Type.GetType(values[2]);
        // ok: csharp-unsafe-reflection
        var known = Type.GetType(KnownTypes[typeName]);
        return Ok(t?.Name + known?.Name);
    }
}
