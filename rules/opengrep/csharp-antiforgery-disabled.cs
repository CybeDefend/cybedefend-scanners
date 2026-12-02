// Annotated test file for csharp-antiforgery-disabled. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace Samples
{
    // ruleid: csharp-antiforgery-disabled
    [IgnoreAntiforgeryToken(Order = 1001)]
    public class TransferModel : PageModel
    {
        public IActionResult OnPost(decimal amount) => Page();
    }

    public class ProfileModel : PageModel
    {
        // ruleid: csharp-antiforgery-disabled
        [IgnoreAntiforgeryToken]
        public IActionResult OnPostChangeEmail(string email)
        {
            return Page();
        }

        // ok: csharp-antiforgery-disabled
        public IActionResult OnPostChangeName(string name)
        {
            return Page();
        }

        // A GET handler does not change state and is not validated anyway.
        // ok: csharp-antiforgery-disabled
        [IgnoreAntiforgeryToken]
        public IActionResult OnGet()
        {
            return Page();
        }
    }

    // A page reachable without signing in has no session to ride on.
    // ok: csharp-antiforgery-disabled
    [AllowAnonymous]
    [IgnoreAntiforgeryToken]
    public class ContactModel : PageModel
    {
        public IActionResult OnPost(string message) => Page();
    }

    public class AccountController : Controller
    {
        // Controllers often opt out for protocol endpoints (OpenID Connect, XML-RPC, webhooks) that carry no cookie:
        // only Razor Pages and global filters are reported.
        // ok: csharp-antiforgery-disabled
        [IgnoreAntiforgeryToken]
        [HttpPost]
        public IActionResult Token() => Ok();
    }

    public static class Startup
    {
        public static void Configure(IServiceCollection services, WebApplication app)
        {
            // ruleid: csharp-antiforgery-disabled
            services.AddControllersWithViews(o => o.Filters.Add(new IgnoreAntiforgeryTokenAttribute()));
            services.AddRazorPages(o =>
            {
                // ruleid: csharp-antiforgery-disabled
                o.Conventions.ConfigureFilter(new IgnoreAntiforgeryTokenAttribute());
            });
            // ok: csharp-antiforgery-disabled
            services.AddControllersWithViews(o => o.Filters.Add(new AutoValidateAntiforgeryTokenAttribute()));
            // Minimal APIs only validate form-bound endpoints, so this is not reported.
            // ok: csharp-antiforgery-disabled
            app.MapPost("/api/items", (Item item) => Results.Ok()).DisableAntiforgery();
        }
    }
}
