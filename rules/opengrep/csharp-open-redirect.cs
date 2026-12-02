// Annotated test file for csharp-open-redirect. Deliberately vulnerable: do not run.
using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class AccountController : Controller
    {
        [HttpPost]
        public IActionResult Login(LoginModel model, string returnUrl)
        {
            // ruleid: csharp-open-redirect
            return Redirect(returnUrl);
        }

        public IActionResult Logout()
        {
            string next = Request.Query["next"];
            // ruleid: csharp-open-redirect
            return new RedirectResult(next);
        }

        public void Classic(string url)
        {
            // ruleid: csharp-open-redirect
            Response.Redirect(url);
        }

        public IActionResult Permanent([FromQuery] string target)
        {
            // ruleid: csharp-open-redirect
            return RedirectPermanent(target);
        }

        public IActionResult Header(string to)
        {
            // ruleid: csharp-open-redirect
            Response.Headers["Location"] = to;
            return StatusCode(302);
        }

        public IActionResult Local(string returnUrl)
        {
            // LocalRedirect refuses URLs that point to another host.
            // ok: csharp-open-redirect
            return LocalRedirect(returnUrl);
        }

        public IActionResult Checked(string returnUrl)
        {
            if (Url.IsLocalUrl(returnUrl))
            {
                // ok: csharp-open-redirect
                return Redirect(returnUrl);
            }
            return RedirectToAction("Index", "Home");
        }

        public IActionResult CheckedInline(string returnUrl, bool sent)
        {
            if (sent && !string.IsNullOrWhiteSpace(returnUrl) && Url.IsLocalUrl(returnUrl))
            {
                // ok: csharp-open-redirect
                return Redirect(returnUrl);
            }
            return RedirectToAction("Index");
        }

        public IActionResult Next(string tenant, string id)
        {
            // GetNextUrl builds the target with Url.Action inside this controller.
            // ok: csharp-open-redirect
            return Redirect(GetNextUrl(tenant, id));
        }

        public IActionResult FixedPath(string id)
        {
            // ok: csharp-open-redirect
            return Redirect("/orders/" + id);
        }

        public IActionResult FixedPathInterpolated(string id)
        {
            // ok: csharp-open-redirect
            return Redirect($"/orders/{id}/details");
        }

        public IActionResult FixedHost(string q)
        {
            // ok: csharp-open-redirect
            return Redirect("https://docs.example.com/search?q=" + Uri.EscapeDataString(q));
        }

        public IActionResult Action(string id)
        {
            // ok: csharp-open-redirect
            return Redirect(Url.Action("Details", "Orders", new { id }));
        }

        public IActionResult SlashOnly(string path)
        {
            // "/" + "/evil.example" is "//evil.example", another host.
            // ruleid: csharp-open-redirect
            return Redirect("/" + path);
        }

        public async Task<IActionResult> Stream(Guid itemId, string mediaSourceId)
        {
            // The URL comes from the application's own media catalogue.
            var info = await _mediaHelper.GetPlaybackInfo(itemId, mediaSourceId).ConfigureAwait(false);
            // ok: csharp-open-redirect
            return Redirect(info.MediaSources[0].Path);
        }

        public IActionResult OAuthCallback(string code, string state)
        {
            // The builder takes its base URL from settings; request values only become arguments.
            // ok: csharp-open-redirect
            return Redirect(CallbackRedirect.BuildAuthorizedUrl(_settings, _orgId, code, state!));
        }

        public async Task<IActionResult> IdentityLogin(LoginInputModel model)
        {
            // The identity server checks ReturnUrl against the client's registered redirect URIs.
            var context = await _interaction.GetAuthorizationContextAsync(model.ReturnUrl);
            if (context != null)
            {
                // ok: csharp-open-redirect
                return Redirect(model.ReturnUrl);
            }
            return Redirect("~/");
        }

        public async Task<IActionResult> Consent(ConsentInputModel model)
        {
            // The redirect target is a field of the result of this controller's own processing step.
            var result = await ProcessConsent(model);
            // ok: csharp-open-redirect
            return Redirect(result.RedirectUri);
        }

        public IActionResult Constant()
        {
            // ok: csharp-open-redirect
            return Redirect("/home");
        }
    }

    public class BaseUrlMiddleware
    {
        public void Invoke(HttpContext httpContext, string baseUrl)
        {
            var uri = new UriBuilder(httpContext.Request.Scheme, "localhost", 80, httpContext.Request.Path.ToString()).Uri;
            var redirectUri = new UriBuilder(httpContext.Request.Scheme, "localhost", 80, baseUrl + "/web/").Uri;
            // A path relative to this site.
            // ok: csharp-open-redirect
            httpContext.Response.Redirect(uri.MakeRelativeUri(redirectUri).ToString());
        }

        public void Raw(HttpContext httpContext)
        {
            string next = httpContext.Request.Query["next"];
            // ruleid: csharp-open-redirect
            httpContext.Response.Redirect(next);
        }
    }

    public static class Endpoints
    {
        public static void Map(WebApplication app)
        {
            // ruleid: csharp-open-redirect
            app.MapGet("/go", (string to) => Results.Redirect(to));
        }
    }

    public class LoginModel : PageModel
    {
        [BindProperty(SupportsGet = true)]
        public string ReturnUrl { get; set; }

        public IActionResult OnPost()
        {
            // ruleid: csharp-open-redirect
            return Redirect(ReturnUrl);
        }

        public IActionResult OnPostLocal()
        {
            // ok: csharp-open-redirect
            return LocalRedirect(ReturnUrl);
        }
    }

    public static class AuthEndpoints
    {
        public static void Map(WebApplication app)
        {
            app.MapGet("/logout", ([FromQuery] string next) =>
                // ruleid: csharp-open-redirect
                Results.Redirect(next));
            app.MapGet("/logout-local", ([FromQuery] string next) =>
                // ok: csharp-open-redirect
                Results.LocalRedirect(next));
        }
    }
}
