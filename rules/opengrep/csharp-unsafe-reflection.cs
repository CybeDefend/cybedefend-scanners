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
