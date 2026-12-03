// Annotated test file for csharp-cookie-missing-secure. Deliberately vulnerable: do not run.
using System;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class SessionController : Controller
    {
        public IActionResult Login(string token)
        {
            // ruleid: csharp-cookie-missing-secure
            Response.Cookies.Append("session", token, new CookieOptions { HttpOnly = true, SameSite = SameSiteMode.Lax });
            return Ok();
        }

        public IActionResult Explicit(string token)
        {
            // ruleid: csharp-cookie-missing-secure
            Response.Cookies.Append("session", token, new CookieOptions { Secure = false, HttpOnly = true });
            return Ok();
        }

        public IActionResult Good(string token)
        {
            // ok: csharp-cookie-missing-secure
            Response.Cookies.Append("session", token, new CookieOptions { Secure = true, HttpOnly = true });
            return Ok();
        }

        public IActionResult Configured(string token, bool https)
        {
            // ok: csharp-cookie-missing-secure
            Response.Cookies.Append("session", token, new CookieOptions { Secure = https, HttpOnly = true });
            return Ok();
        }

        public IActionResult Delete()
        {
            // ok: csharp-cookie-missing-secure
            Response.Cookies.Append("session", "", new CookieOptions { Expires = DateTimeOffset.UnixEpoch });
            return Ok();
        }
    }

    public static class Policy
    {
        public static void Use(IApplicationBuilder app)
        {
            // ruleid: csharp-cookie-missing-secure
            app.UseCookiePolicy(new CookiePolicyOptions { Secure = CookieSecurePolicy.None });
            // ok: csharp-cookie-missing-secure
            app.UseCookiePolicy(new CookiePolicyOptions { Secure = CookieSecurePolicy.Always });
        }
    }
}

// ---- Adversarial cases ----
public class Adv5CookieMissingSecureController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Cookie1(HttpResponse resp, string v) {
    // ruleid: csharp-cookie-missing-secure
    resp.Cookies.Append("session", v, new CookieOptions { HttpOnly = false, Secure = false }); }
  void Adv5Cookie2(HttpResponse resp, string v) {
    // ok: csharp-cookie-missing-secure
    resp.Cookies.Append("session", v, new CookieOptions { HttpOnly = true, Secure = true, SameSite = SameSiteMode.Strict }); }
  void Adv5Cookie4(HttpResponse resp, string v) {
    // ruleid: csharp-cookie-missing-secure
    var o = new CookieOptions(); o.Secure = false; resp.Cookies.Append("sid", v, o); }
}
