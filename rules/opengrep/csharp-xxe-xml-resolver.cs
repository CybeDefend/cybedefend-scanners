// Annotated test file for csharp-xxe-xml-resolver. Deliberately vulnerable: do not run.
using System.IO;
using System.Xml;

namespace Samples
{
    public class XmlLoader
    {
        public XmlDocument Load(Stream input)
        {
            var doc = new XmlDocument();
            // ruleid: csharp-xxe-xml-resolver
            doc.XmlResolver = new XmlUrlResolver();
            doc.Load(input);
            return doc;
        }

        public XmlReader Reader(Stream input)
        {
            // ruleid: csharp-xxe-xml-resolver
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Parse,
                XmlResolver = new XmlUrlResolver(),
            };
            return XmlReader.Create(input, settings);
        }

        public XmlDocument Safe(Stream input)
        {
            // ok: csharp-xxe-xml-resolver
            var doc = new XmlDocument { XmlResolver = null };
            doc.Load(input);
            return doc;
        }

        public XmlReader SafeReader(Stream input)
        {
            // ok: csharp-xxe-xml-resolver
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
            return XmlReader.Create(input, settings);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5XxeXmlResolverController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Xxe2(string xml) {
    // ruleid: csharp-xxe-xml-resolver
    var d = new XmlDocument(); d.XmlResolver = new XmlUrlResolver(); d.LoadXml(xml); }
  void Adv5Xxe3(string xml) {
    // ok: csharp-xxe-xml-resolver
    var d = new XmlDocument { XmlResolver = null }; d.LoadXml(xml); }
}
