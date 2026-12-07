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

// ---- Adversarial cases ----
public class Adv5OpenRedirectController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  [HttpGet] public IActionResult Adv5Red1(string returnUrl) {
    // ruleid: csharp-open-redirect
    return Redirect(returnUrl); }
  [HttpGet] public IActionResult Adv5Red2(string returnUrl) {
    // ok: csharp-open-redirect
    if (Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl); return Redirect("/"); }
  [HttpGet] public IActionResult Adv5Red3(string returnUrl) {
    // ok: csharp-open-redirect
    return LocalRedirect(returnUrl); }
  [HttpGet] public IActionResult Adv5Red4(string returnUrl) {
    // ruleid: csharp-open-redirect
    return Redirect(string.IsNullOrEmpty(returnUrl) ? "/" : returnUrl); }
  [HttpGet] public IActionResult Adv5Red5(string returnUrl) {
    // ruleid: csharp-open-redirect
    return Redirect(returnUrl ?? "/"); }
  [HttpGet] public IActionResult Adv5Red6(string returnUrl) {
    if (!Url.IsLocalUrl(returnUrl)) return BadRequest();
    // ok: csharp-open-redirect
    return Redirect(returnUrl); }
  [HttpGet] public IActionResult Adv5Red7(string returnUrl) {
    // ruleid: csharp-open-redirect
    if (returnUrl.StartsWith("/")) return Redirect(returnUrl); return Redirect("/"); }
  public IActionResult Adv5R1(string returnUrl) {
    if (!string.IsNullOrEmpty(returnUrl) && Url.IsLocalUrl(returnUrl)) return Redirect(returnUrl);
    // ok: csharp-open-redirect
    return RedirectToAction("Index"); }
  public IActionResult Adv5R2(string returnUrl) {
    if (string.IsNullOrEmpty(returnUrl) || !Url.IsLocalUrl(returnUrl)) return RedirectToAction("Index");
    // ok: csharp-open-redirect
    return Redirect(returnUrl); }
  public IActionResult Adv5R3(string returnUrl) {
    if (string.IsNullOrEmpty(returnUrl) || !Url.IsLocalUrl(returnUrl)) { returnUrl = "/"; }
    // ok: csharp-open-redirect
    return Redirect(returnUrl); }
  public IActionResult Adv5R4(string returnUrl) {
    returnUrl = Url.IsLocalUrl(returnUrl) ? returnUrl : "/";
    // ok: csharp-open-redirect
    return Redirect(returnUrl); }
  public IActionResult Adv5R5(string returnUrl) {
    // ok: csharp-open-redirect
    return Url.IsLocalUrl(returnUrl) ? Redirect(returnUrl) : Redirect("/"); }
  public IActionResult Adv5R6(string returnUrl) {
    // ruleid: csharp-open-redirect
    if (returnUrl != null) return Redirect(returnUrl);
    return Redirect("/"); }
  public IActionResult Adv5R7(string returnUrl) {
    var target = "/";
    if (Url.IsLocalUrl(returnUrl)) target = returnUrl;
    // ok: csharp-open-redirect
    return Redirect(target); }
  public ActionResult Adv5Rd1(int id, string culture) {
    var query = string.IsNullOrWhiteSpace(culture) ? string.Empty : $"?culture={culture}";
    // ok: csharp-open-redirect
    return RedirectPermanent($"../../{id}{query}"); }
  public ActionResult Adv5Rd2(string next) {
    // ruleid: csharp-open-redirect
    return Redirect("~/" + next); }
  public ActionResult Adv5Rd3(string next) {
    // ok: csharp-open-redirect
    return Redirect("~/app/" + next); }
  public ActionResult Adv5Rd4(string next) {
    // ok: csharp-open-redirect
    return Redirect("?page=" + next); }
  public ActionResult Adv5Rd5(string next) {
    // ok: csharp-open-redirect
    return Redirect($"./{next}"); }
  public ActionResult Adv5Rd6(string next) {
    if (!WebPath.IsWellFormedWebPath(next, UriKind.Relative)) return BadRequest();
    // ok: csharp-open-redirect
    return Redirect(next); }
  public ActionResult Adv5Rd7(string next) {
    if (!Uri.IsWellFormedUriString(next, UriKind.Relative)) return BadRequest();
    // ruleid: csharp-open-redirect
    return Redirect(next); }
  public ActionResult Adv5Rd8(string next) {
    if (IsSafeRedirectUrl(next)) return Redirect(next);
    // ok: csharp-open-redirect
    return Redirect("/"); }
}

// ---- Adversarial cases: stored data, link builders, static helpers ----
public class Adv5OpenRedirectBController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  public async Task<IActionResult> Adv5Lk1(string name) {
    var app = new AppData { Name = name };
    var url = await type.ConfigureLink(app);
    // ok: csharp-open-redirect
    return Redirect(url); }
  public IActionResult Adv5Lk2(string invoiceId) {
    // ok: csharp-open-redirect
    return Redirect(linkGenerator.GetUriByAction(HttpContext, "Checkout", "Invoice", new { invoiceId })); }
  public IActionResult Adv5Lk3(string invoiceId) {
    var url = Url.Action("Checkout", new { invoiceId });
    var query = Request.Query.Where(p => p.Key != "id");
    // ok: csharp-open-redirect
    return RedirectPermanent(QueryHelpers.AddQueryString(url, query)); }
  public IActionResult Adv5Lk4(string target, string q) {
    // ruleid: csharp-open-redirect
    return Redirect(QueryHelpers.AddQueryString(target, "q", q)); }
  public IActionResult Adv5Lk5(string extra) {
    var ub = new UriBuilder(_cfg.CheckoutUrl); ub.Query = extra;
    // ok: csharp-open-redirect
    return Redirect(ub.Uri.AbsoluteUri); }
  public IActionResult Adv5Lk6(string host) {
    var ub = new UriBuilder("https", host);
    // ruleid: csharp-open-redirect
    return Redirect(ub.Uri.AbsoluteUri); }
  public IActionResult Adv5Lk7(string catchall) {
    var newPath = "/server/translations" + (string.IsNullOrEmpty(catchall) ? "" : $"/{catchall}");
    // ok: csharp-open-redirect
    return RedirectPermanentPreserveMethod(newPath + Request.QueryString); }
  public async Task<IActionResult> Adv5Lk8(string slug) {
    var alias = await api.Aliases.GetByAliasUrlAsync($"/{slug}", 1);
    // ok: csharp-open-redirect
    return Redirect(alias.RedirectUrl); }
  public async Task<IActionResult> Adv5Lk9(string id) {
    await using var ctx = _factory.CreateContext();
    var checkout = await ctx.PlanCheckouts.GetCheckout(id);
    // ok: csharp-open-redirect
    return Redirect(checkout.RedirectUrl); }
  public IActionResult Adv5Lk10(string returnUrl) {
    var user = _db.Users.Find(1);
    // ruleid: csharp-open-redirect
    return Redirect(returnUrl); }
}

// ---- Classic ASP.NET handler: the response is a typed parameter ----
public class LegacyRedirectHandler
{
  public void Go(HttpRequest req, HttpResponse resp) {
    string next = req.Params.Get("next");
    // ruleid: csharp-open-redirect
    resp.Redirect(next);
  }
  public void GoHome(HttpRequest req, HttpResponse resp) {
    // ok: csharp-open-redirect
    resp.Redirect("/home?from=" + System.Uri.EscapeDataString(req.Params.Get("from")));
  }
  public void Forward(HttpRequest req, Router router) {
    // a Redirect method on an unrelated object
    // ok: csharp-open-redirect
    router.Redirect(req.Params.Get("next"));
  }
}
