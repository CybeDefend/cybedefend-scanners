// Annotated test file for csharp-cookie-missing-httponly. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.CookiePolicy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class SessionController : Controller
    {
        public IActionResult Login(string token)
        {
            // ruleid: csharp-cookie-missing-httponly
            Response.Cookies.Append("session", token, new CookieOptions { Secure = true });
            return Ok();
        }

        public IActionResult Explicit(string token)
        {
            // ruleid: csharp-cookie-missing-httponly
            Response.Cookies.Append("session", token, new CookieOptions { Secure = true, HttpOnly = false });
            return Ok();
        }

        public IActionResult Good(string token)
        {
            // ok: csharp-cookie-missing-httponly
            Response.Cookies.Append("session", token, new CookieOptions { Secure = true, HttpOnly = true });
            return Ok();
        }
    }

    public static class Policy
    {
        public static void Use(IApplicationBuilder app)
        {
            // ruleid: csharp-cookie-missing-httponly
            app.UseCookiePolicy(new CookiePolicyOptions { HttpOnly = HttpOnlyPolicy.None });
            // ok: csharp-cookie-missing-httponly
            app.UseCookiePolicy(new CookiePolicyOptions { HttpOnly = HttpOnlyPolicy.Always });
        }
    }
}
