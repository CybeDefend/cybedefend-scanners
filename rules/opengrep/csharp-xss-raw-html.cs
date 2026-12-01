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
}
