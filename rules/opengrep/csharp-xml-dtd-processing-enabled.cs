// Annotated test file for csharp-xml-dtd-processing-enabled. Deliberately vulnerable: do not run.
using System.IO;
using System.Xml;

namespace Samples
{
    public class XmlLoader
    {
        public XmlReader Reader(Stream input)
        {
            // ruleid: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
            return XmlReader.Create(input, settings);
        }

        public XmlReader Assigned(Stream input)
        {
            var settings = new XmlReaderSettings();
            // ruleid: csharp-xml-dtd-processing-enabled
            settings.DtdProcessing = DtdProcessing.Parse;
            return XmlReader.Create(input, settings);
        }

        public XmlTextReader Legacy(Stream input)
        {
            var reader = new XmlTextReader(input);
            // ruleid: csharp-xml-dtd-processing-enabled
            reader.ProhibitDtd = false;
            return reader;
        }

        public XmlReader Prohibit(Stream input)
        {
            // ok: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
            return XmlReader.Create(input, settings);
        }

        public XmlReader Ignore(Stream input)
        {
            // ok: csharp-xml-dtd-processing-enabled
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore };
            return XmlReader.Create(input, settings);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5XmlDtdProcessingEnabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Xxe1(string xml) {
    // ruleid: csharp-xml-dtd-processing-enabled
    var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse }; var r = XmlReader.Create(new StringReader(xml), s); }
  void Adv5Xxe4(string xml) {
    // ruleid: csharp-xml-dtd-processing-enabled
    var r = new XmlTextReader(new StringReader(xml)); r.DtdProcessing = DtdProcessing.Parse; }
  void Adv5Xxe5(string xml) {
    // ok: csharp-xml-dtd-processing-enabled
    var s = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit }; }
  void Adv5Xxe6(string xml) {
    // ruleid: csharp-xml-dtd-processing-enabled
    var s = new XmlReaderSettings(); s.ProhibitDtd = false; }
}
