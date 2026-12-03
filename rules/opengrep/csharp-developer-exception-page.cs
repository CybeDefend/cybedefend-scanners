// Annotated test file for csharp-developer-exception-page. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

namespace Samples
{
    public class Startup
    {
        public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
        {
            // ruleid: csharp-developer-exception-page
            app.UseDeveloperExceptionPage();
        }

        public void Guarded(IApplicationBuilder app, IWebHostEnvironment env)
        {
            if (env.IsDevelopment())
            {
                // ok: csharp-developer-exception-page
                app.UseDeveloperExceptionPage();
            }
            else
            {
                app.UseExceptionHandler("/Error");
            }
        }

        public void Minimal(WebApplication app)
        {
            if (!app.Environment.IsDevelopment())
            {
                app.UseExceptionHandler("/Error");
            }
            else
            {
                // ok: csharp-developer-exception-page
                app.UseDeveloperExceptionPage();
            }
        }

        public void OneLine(IApplicationBuilder app, IWebHostEnvironment env)
        {
            // ok: csharp-developer-exception-page
            if (env.IsDevelopment()) app.UseDeveloperExceptionPage();
        }
    }
}

namespace Samples.Configured
{
    public static class Extensions
    {
        public static void UseErrors(IApplicationBuilder app, bool displayFullErrorStack, IWebHostEnvironment env)
        {
            var useDetailedExceptionPage = displayFullErrorStack || env.IsDevelopment();
            if (useDetailedExceptionPage)
            {
                // An explicit setting, off unless an operator turns it on.
                // ok: csharp-developer-exception-page
                app.UseDeveloperExceptionPage();
            }
        }
    }
}

// ---- Adversarial cases ----
public class Adv5DeveloperExceptionPageController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public void Adv5Dev1(IApplicationBuilder app) {
    // ruleid: csharp-developer-exception-page
    app.UseDeveloperExceptionPage(); }
  public void Adv5Dev2(IApplicationBuilder app, IWebHostEnvironment env) {
    // ok: csharp-developer-exception-page
    if (env.IsDevelopment()) { app.UseDeveloperExceptionPage(); } else { app.UseExceptionHandler("/error"); } }
  public void Adv5Dev3(IApplicationBuilder app, IWebHostEnvironment env) {
    if (!env.IsProduction() || true) { app.UseHsts(); }
    // ruleid: csharp-developer-exception-page
    app.UseDeveloperExceptionPage(); }
  public void Adv5Dev4(IApplicationBuilder app, IWebHostEnvironment env) {
    // ok: csharp-developer-exception-page
    if (env.IsDevelopment() || env.IsEnvironment("Local")) app.UseDeveloperExceptionPage(); }
}
