// Annotated test file for csharp-newtonsoft-typenamehandling. Deliberately vulnerable: do not run.
using Newtonsoft.Json;

namespace Samples
{
    public class Json
    {
        public object Read(string json)
        {
            // ruleid: csharp-newtonsoft-typenamehandling
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
            return JsonConvert.DeserializeObject(json, settings);
        }

        public object ReadAuto(string json)
        {
            var settings = new JsonSerializerSettings();
            // ruleid: csharp-newtonsoft-typenamehandling
            settings.TypeNameHandling = TypeNameHandling.Auto;
            return JsonConvert.DeserializeObject<Message>(json, settings);
        }

        public object ReadObjects(string json)
        {
            // ruleid: csharp-newtonsoft-typenamehandling
            return JsonConvert.DeserializeObject(json, new JsonSerializerSettings
            {
                NullValueHandling = NullValueHandling.Ignore,
                TypeNameHandling = TypeNameHandling.Objects,
            });
        }

        public object ReadBound(string json)
        {
            // A binder restricts $type to known types.
            // ok: csharp-newtonsoft-typenamehandling
            var settings = new JsonSerializerSettings
            {
                TypeNameHandling = TypeNameHandling.Auto,
                SerializationBinder = new KnownTypesBinder(),
            };
            return JsonConvert.DeserializeObject(json, settings);
        }

        public object ReadBoundLater(string json)
        {
            var settings = new JsonSerializerSettings();
            settings.SerializationBinder = new KnownTypesBinder();
            // ok: csharp-newtonsoft-typenamehandling
            settings.TypeNameHandling = TypeNameHandling.Auto;
            return JsonConvert.DeserializeObject(json, settings);
        }

        public object ReadNone(string json)
        {
            // ok: csharp-newtonsoft-typenamehandling
            var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
            return JsonConvert.DeserializeObject(json, settings);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5NewtonsoftTypenamehandlingController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5D2(string json) {
    // ruleid: csharp-newtonsoft-typenamehandling
    return Ok(JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All })); }
  public IActionResult Adv5D3(string json) {
    // ok: csharp-newtonsoft-typenamehandling
    return Ok(JsonConvert.DeserializeObject<Dto>(json)); }
  public IActionResult Adv5D4(string json) {
    // ok: csharp-newtonsoft-typenamehandling
    return Ok(JsonConvert.DeserializeObject(json, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None })); }
  public IActionResult Adv5D5(string json) {
    // ruleid: csharp-newtonsoft-typenamehandling
    var s = new JsonSerializerSettings(); s.TypeNameHandling = TypeNameHandling.Auto; return Ok(JsonConvert.DeserializeObject(json, s)); }
}
