// Annotated test file for csharp-insecure-deserialization. Deliberately vulnerable: do not run.
using System.IO;
using System.Runtime.Remoting.Channels;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Web.Script.Serialization;
using System.Web.UI;

namespace Samples
{
    public class Loader
    {
        public object Load(Stream input)
        {
            var formatter = new BinaryFormatter();
            // ruleid: csharp-insecure-deserialization
            return formatter.Deserialize(input);
        }

        public object Inline(Stream input)
        {
            // ruleid: csharp-insecure-deserialization
            return new BinaryFormatter().Deserialize(input);
        }

        public object ViewState(string data)
        {
            LosFormatter los = new LosFormatter();
            // ruleid: csharp-insecure-deserialization
            return los.Deserialize(data);
        }

        public object Ndc(Stream s)
        {
            var ser = new NetDataContractSerializer();
            // ruleid: csharp-insecure-deserialization
            return ser.ReadObject(s);
        }

        public object Js(string json)
        {
            // ruleid: csharp-insecure-deserialization
            var serializer = new JavaScriptSerializer(new SimpleTypeResolver());
            return serializer.DeserializeObject(json);
        }

        public void Remoting(BinaryServerFormatterSinkProvider provider)
        {
            // ruleid: csharp-insecure-deserialization
            provider.TypeFilterLevel = TypeFilterLevel.Full;
        }

        public void Save(Stream output, object graph)
        {
            // Serializing does not create objects from untrusted data.
            // ok: csharp-insecure-deserialization
            new BinaryFormatter().Serialize(output, graph);
        }

        public Order SafeJson(string json)
        {
            // ok: csharp-insecure-deserialization
            return JsonSerializer.Deserialize<Order>(json);
        }

        public object PlainJs(string json)
        {
            // Without a type resolver JavaScriptSerializer creates only the requested type.
            // ok: csharp-insecure-deserialization
            return new JavaScriptSerializer().Deserialize<Order>(json);
        }

        public object Contract(Stream s)
        {
            // ok: csharp-insecure-deserialization
            return new DataContractSerializer(typeof(Order)).ReadObject(s);
        }
    }

    public class PicklerSamples
    {
        public object Load(Stream body)
        {
            var serializer = FsPickler.CreateBinarySerializer();
            // ruleid: csharp-insecure-deserialization
            return serializer.Deserialize<object>(body);
        }

        public Order LoadJson(TextReader reader)
        {
            // ruleid: csharp-insecure-deserialization
            return CsPickler.CreateJsonSerializer(indent: false).UnPickleOfString<Order>(reader.ReadToEnd());
        }

        public byte[] Save(Order order)
        {
            var serializer = FsPickler.CreateBinarySerializer();
            // Writing is not the dangerous direction.
            // ok: csharp-insecure-deserialization
            return serializer.Pickle(order);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5InsecureDeserializationController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5D1() {
    // ruleid: csharp-insecure-deserialization
    var f = new BinaryFormatter(); return Ok(f.Deserialize(Request.Body)); }
  public IActionResult Adv5D6(Stream st) {
    // ruleid: csharp-insecure-deserialization
    var f = new System.Runtime.Serialization.NetDataContractSerializer(); return Ok(f.Deserialize(st)); }
  public IActionResult Adv5D7(string xml) {
    // ruleid: csharp-insecure-deserialization
    var s = new System.Web.Script.Serialization.JavaScriptSerializer(new System.Web.Script.Serialization.SimpleTypeResolver()); return Ok(s.DeserializeObject(xml)); }
  public IActionResult Adv5D8(string data) {
    // ruleid: csharp-insecure-deserialization
    var lf = new System.Web.UI.LosFormatter(); return Ok(lf.Deserialize(data)); }
  // code injection
}

// --- A formatter restricted by a SerializationBinder (greenshot CVE-2023-34634 fix) ---
public class BinderRestrictedReader
{
    public object ReadAny(Stream stream)
    {
        var formatter = new BinaryFormatter();
        // ruleid: csharp-insecure-deserialization
        return formatter.Deserialize(stream);
    }

    public object ReadKnownTypes(Stream stream)
    {
        var formatter = new BinaryFormatter();
        formatter.Binder = new KnownTypesBinder();
        // ok: csharp-insecure-deserialization
        return formatter.Deserialize(stream);
    }

    public object ReadKnownTypesInitializer(Stream stream)
    {
        var formatter = new BinaryFormatter { Binder = new KnownTypesBinder() };
        // ok: csharp-insecure-deserialization
        return formatter.Deserialize(stream);
    }
}
