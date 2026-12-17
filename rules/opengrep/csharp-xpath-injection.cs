// Annotated test file for csharp-xpath-injection. Deliberately vulnerable: do not run.
using System.Linq;
using System.Xml;
using System.Xml.XPath;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class CatalogController : Controller
    {
        private readonly XmlDocument _doc;

        public IActionResult Login(string user, string pass)
        {
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + user + "' and password='" + pass + "']");
            return Ok(node != null);
        }

        public IActionResult Items([FromQuery] string category)
        {
            // ruleid: csharp-xpath-injection
            var nodes = _doc.SelectNodes($"/catalog/item[@category='{category}']");
            return Ok(nodes.Count);
        }

        public IActionResult Compile(string expr)
        {
            // ruleid: csharp-xpath-injection
            var x = XPathExpression.Compile(expr);
            return Ok(x.Expression);
        }

        public IActionResult Constant()
        {
            // ok: csharp-xpath-injection
            var nodes = _doc.SelectNodes("/catalog/item");
            return Ok(nodes.Count);
        }

        public IActionResult ById(int id)
        {
            // ok: csharp-xpath-injection
            var node = _doc.SelectSingleNode("/catalog/item[@id=" + id + "]");
            return Ok(node);
        }

        public IActionResult Linq(string name, Product[] products)
        {
            // LINQ Select is not an XPath query.
            // ok: csharp-xpath-injection
            var names = products.Where(p => p.Name == name).Select(p => p.Name);
            return Ok(names);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5XpathInjectionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5XP1(string name, XmlDocument doc) {
    // ruleid: csharp-xpath-injection
    return Ok(doc.SelectSingleNode("//user[name='" + name + "']")); }
  public IActionResult Adv5XP2(string name, XPathNavigator nav) {
    // ruleid: csharp-xpath-injection
    return Ok(nav.Select($"//user[@id='{name}']")); }
  public IActionResult Adv5XP3(int id, XmlDocument doc) {
    // ok: csharp-xpath-injection
    return Ok(doc.SelectSingleNode("//user[@id=" + id + "]")); }
  public IActionResult Adv5XP4(string name, XmlDocument doc) {
    // ruleid: csharp-xpath-injection
    var expr = XPathExpression.Compile("//user[name='" + name + "']"); return Ok(doc.CreateNavigator().Select(expr)); }
  // regex
}

// ---- Classic ASP.NET handler: typed request, XML-escaped values ----
public class LegacyDirectoryHandler
{
  public void Lookup(HttpRequest req, HttpResponse resp, XPathNavigator nav) {
    string name = req.Params.Get("name");
    // ruleid: csharp-xpath-injection
    var hit = nav.Evaluate("//users/user[name/text()='" + name + "']/secret/text()");
  }
  public void LookupEscaped(HttpRequest req, HttpResponse resp, XPathNavigator nav) {
    // both quote characters become entities, the literal cannot be closed
    string name = System.Security.SecurityElement.Escape(req.Params.Get("name"));
    // ok: csharp-xpath-injection
    var hit = nav.Evaluate("//users/user[name/text()='" + name + "']/secret/text()");
  }
  public void LookupReplaced(HttpRequest req, HttpResponse resp, XPathNavigator nav) {
    // removing one quote character leaves the other
    string name = req.QueryString["name"].Replace("'", "");
    // ruleid: csharp-xpath-injection
    var hit = nav.Evaluate("//users/user[name/text()=\"" + name + "\"]/secret/text()");
  }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class XpathInjectionFlowController : Controller
    {
        private readonly IXpathInjectionService _xpathInjectionService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + value + "']");
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _xpathInjectionService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _xpathInjectionService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + same + "']");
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
            // ok: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + constant + "']");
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
            // ok: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + number + "']");
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _xpathInjectionService.FindRecord(input);
            // ok: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + record.Name + "']");
            return Ok();
        }
    }

    public interface IXpathInjectionService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class XpathInjectionService : IXpathInjectionService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + value + "']");
        }

        public void Forward(string value)
        {
            XpathInjectionHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + key + "']");
            return new Record();
        }
    }

    public static class XpathInjectionHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-xpath-injection
            var node = _doc.SelectSingleNode("//user[name='" + value + "']");
        }
    }
}

// --- A node found by its id comes from the parsed document ---
public class KoboPositionsController : Controller
{
    private readonly HtmlAgilityPack.HtmlDocument _doc = new();
    private readonly HtmlAgilityPack.HtmlDocument _reader = new();

    public string Decode(string koboSpan)
    {
        var element = _doc.GetElementbyId(koboSpan);
        var path = element.XPath;
        // ok: csharp-xpath-injection
        return _reader.DocumentNode.SelectSingleNode("/html/body" + path)?.InnerText;
    }

    public string DecodeRaw(string koboSpan)
    {
        // ruleid: csharp-xpath-injection
        return _reader.DocumentNode.SelectSingleNode("//*[@id='" + koboSpan + "']")?.InnerText;
    }
}
