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
