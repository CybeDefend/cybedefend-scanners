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

// Binders that let Json.NET resolve the name, then check the outer type only.
public class OuterTypeBinder : DefaultSerializationBinder
{
  public override Type BindToType(string assemblyName, string typeName)
  {
    // ruleid: csharp-newtonsoft-typenamehandling
    var type = base.BindToType(assemblyName, typeName);
    if (!IsSupported(type)) throw new NotSupportedException(typeName);
    return type;
  }

  private static bool IsSupported(Type type) => type.Namespace == "Shop.Models";
}

public class LookupBinder : ISerializationBinder
{
  public Type BindToType(string assemblyName, string typeName)
  {
    // ruleid: csharp-newtonsoft-typenamehandling
    var type = Type.GetType(typeName + ", " + assemblyName);
    if (type == null || type.Namespace != "Shop.Models") throw new NotSupportedException(typeName);
    return type;
  }

  public void BindToName(Type serializedType, out string assemblyName, out string typeName)
  {
    assemblyName = serializedType.Assembly.FullName;
    typeName = serializedType.FullName;
  }
}

// The same binder once it checks the generic arguments too.
public class GenericAwareBinder : DefaultSerializationBinder
{
  public override Type BindToType(string assemblyName, string typeName)
  {
    // ok: csharp-newtonsoft-typenamehandling
    var type = base.BindToType(assemblyName, typeName);
    Verify(type);
    return type;
  }

  private static void Verify(Type type)
  {
    if (type.Namespace != "Shop.Models") throw new NotSupportedException(type.FullName);
    if (type.IsGenericType)
    {
      foreach (var argument in type.GetGenericArguments())
      {
        Verify(argument);
      }
    }
  }
}

// An exact list of full names, compared before the name is resolved.
public class ExactNameBinder : DefaultSerializationBinder
{
  private static readonly HashSet<string> Known = new() { "Shop.Models.Order" };

  public override Type BindToType(string assemblyName, string typeName)
  {
    if (!Known.Contains(typeName)) throw new NotSupportedException(typeName);
    // ok: csharp-newtonsoft-typenamehandling
    return base.BindToType(assemblyName, typeName);
  }
}

// The resolved type must be one of an exact set of types.
public class TypeSetBinder : DefaultSerializationBinder
{
  private static readonly HashSet<Type> Allowed = new() { typeof(Order), typeof(List<Order>) };

  public override Type BindToType(string assemblyName, string typeName)
  {
    // ok: csharp-newtonsoft-typenamehandling
    var type = base.BindToType(assemblyName, typeName);
    if (!Allowed.Contains(type))
    {
      throw new NotSupportedException(typeName);
    }
    return type;
  }
}
