// Annotated test file for csharp-xss-raw-html. Deliberately vulnerable: do not run.
using System.Net;
using System.Text.Encodings.Web;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class ProfileController : Controller
    {
        public IActionResult Bio(string bio)
        {
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(bio);
            return View();
        }

        public IActionResult Page([FromQuery] string title)
        {
            // ruleid: csharp-xss-raw-html
            return Content("<h1>" + title + "</h1>", "text/html");
        }

        public async Task Write()
        {
            string name = Request.Query["name"];
            // ruleid: csharp-xss-raw-html
            await Response.WriteAsync($"<p>Hello {name}</p>");
        }

        public IActionResult Blazorish(string html)
        {
            // ruleid: csharp-xss-raw-html
            var markup = (MarkupString)html;
            return Ok(markup.Value);
        }

        public IActionResult Encoded(string bio)
        {
            // ok: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(HtmlEncoder.Default.Encode(bio));
            return View();
        }

        public IActionResult WebEncoded(string title)
        {
            // ok: csharp-xss-raw-html
            return Content("<h1>" + WebUtility.HtmlEncode(title) + "</h1>", "text/html");
        }

        public IActionResult PlainText(string title)
        {
            // text/plain is not rendered as HTML.
            // ok: csharp-xss-raw-html
            return Content("Hello " + title, "text/plain");
        }

        public async Task Json(string name)
        {
            Response.ContentType = "application/json";
            // ok: csharp-xss-raw-html
            await Response.WriteAsync("{\"name\":\"" + name + "\"}");
        }

        public IActionResult Razor(string bio)
        {
            // Passing the string to the view lets Razor encode it.
            // ok: csharp-xss-raw-html
            ViewBag.Bio = bio;
            return View();
        }

        public IActionResult Scripts(IHttpContextAccessor accessor)
        {
            // PathBase is the application's configured mount point, not attacker input.
            var pathBase = accessor.HttpContext.Request.PathBase;
            // ok: csharp-xss-raw-html
            ViewBag.Scripts = new HtmlString("<script src=\"" + pathBase + "/js/app.js\"></script>");
            return View();
        }

        public IActionResult Constant()
        {
            // ok: csharp-xss-raw-html
            ViewBag.Footer = new HtmlString("<br/>");
            return View();
        }
    }

    public class PreviewModel : PageModel
    {
        [BindProperty]
        public string Body { get; set; }

        public IActionResult OnPost()
        {
            // ruleid: csharp-xss-raw-html
            ViewData["Preview"] = new HtmlString(Body);
            // ok: csharp-xss-raw-html
            ViewData["Text"] = Body;
            return Page();
        }
    }

    public class SearchBox : ComponentBase
    {
        [SupplyParameterFromQuery(Name = "q")]
        public string Query { get; set; }

        [Parameter]
        public string Label { get; set; }

        protected MarkupString Render()
        {
            // ruleid: csharp-xss-raw-html
            return new MarkupString("<b>" + Query + "</b>");
        }

        protected MarkupString RenderLabel()
        {
            // A component parameter set by the parent component, not by the URL.
            // ok: csharp-xss-raw-html
            return new MarkupString("<b>" + Label + "</b>");
        }
    }
}

// ---- Adversarial cases ----
public class Adv5XssRawHtmlController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public IActionResult Adv5X1(string q) {
    // ruleid: csharp-xss-raw-html
    return Content("<h1>" + q + "</h1>", "text/html"); }
  public IActionResult Adv5X2(string q) {
    // ok: csharp-xss-raw-html
    return Content("<h1>" + WebUtility.HtmlEncode(q) + "</h1>", "text/html"); }
  public IActionResult Adv5X3(string q) {
    // ok: csharp-xss-raw-html
    return Content(q, "text/plain"); }
  public IActionResult Adv5X4(string q) {
    // ruleid: csharp-xss-raw-html
    ViewBag.Html = new HtmlString("<b>" + q + "</b>"); return View(); }
  public IActionResult Adv5X5(string q) {
    // ruleid: csharp-xss-raw-html
    return new ContentResult { Content = $"<p>{q}</p>", ContentType = "text/html; charset=utf-8" }; }
  public IActionResult Adv5X6(string q) {
    // ok: csharp-xss-raw-html
    return new ContentResult { Content = System.Text.Encodings.Web.HtmlEncoder.Default.Encode(q), ContentType = "text/html" }; }
  public IActionResult Adv5X7(string q) {
    return Json(new { q }); }
  // ok: csharp-xss-raw-html
  // ldap
}

// ---- Classic ASP.NET handler: the response is a typed parameter ----
public class LegacyGreetingHandler
{
  public void Greet(HttpRequest req, HttpResponse resp) {
    string who = req.QueryString["who"];
    // ruleid: csharp-xss-raw-html
    resp.Write("<p>Hello " + who + "</p>");
  }
  public void GreetEncoded(HttpRequest req, HttpResponse resp) {
    // ok: csharp-xss-raw-html
    resp.Write("<p>Hello " + WebUtility.HtmlEncode(req.QueryString["who"]) + "</p>");
  }
  public void Log(HttpRequest req, System.IO.TextWriter log) {
    // a text writer is not the HTTP response
    // ok: csharp-xss-raw-html
    log.Write("<p>Hello " + req.QueryString["who"] + "</p>");
  }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class XssRawHtmlFlowController : Controller
    {
        private readonly IXssRawHtmlService _xssRawHtmlService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(value);
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _xssRawHtmlService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _xssRawHtmlService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(same);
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
            // ok: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(constant);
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
            // ok: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(number);
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _xssRawHtmlService.FindRecord(input);
            // ok: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(record.Name);
            return Ok();
        }
    }

    public interface IXssRawHtmlService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class XssRawHtmlService : IXssRawHtmlService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(value);
        }

        public void Forward(string value)
        {
            XssRawHtmlHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(key);
            return new Record();
        }
    }

    public static class XssRawHtmlHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-xss-raw-html
            ViewBag.Bio = new HtmlString(value);
        }
    }
}

// --- Web Forms page: the upload goes through a method of the page ---
public partial class Browser : System.Web.UI.Page
{
    protected void Page_Load(object sender, EventArgs e)
    {
        var uploadedFile = HttpContext.Current.Request.Files[0];
        this.UploadFile(uploadedFile);
        this.UploadFileEncoded(uploadedFile);
    }

    private void UploadFile(HttpPostedFile file)
    {
        var fileName = Path.GetFileName(file.FileName).Trim();
        var fileUrl = "/portals/0/" + fileName;
        // ruleid: csharp-xss-raw-html
        this.Response.Write($"{{\"uploaded\": 1, \"fileName\": \"{fileName}\", \"url\": \"{fileUrl}\"}}");
    }

    private void UploadFileEncoded(HttpPostedFile file)
    {
        var fileName = Path.GetFileName(file.FileName).Trim();
        // ok: csharp-xss-raw-html
        this.Response.Write($"{{\"uploaded\": 1, \"fileName\": {HttpUtility.JavaScriptStringEncode(fileName, addDoubleQuotes: true)}}}");
    }
}
