// Annotated test file for csharp-directory-browsing-enabled. Deliberately vulnerable: do not run.
using Microsoft.AspNetCore.Builder;
using Microsoft.Extensions.DependencyInjection;

namespace Samples
{
    public class Startup
    {
        public void ConfigureServices(IServiceCollection services)
        {
            // ruleid: csharp-directory-browsing-enabled
            services.AddDirectoryBrowser();
        }

        public void Configure(IApplicationBuilder app)
        {
            // ruleid: csharp-directory-browsing-enabled
            app.UseDirectoryBrowser();
            // ok: csharp-directory-browsing-enabled
            app.UseStaticFiles();
            // ok: csharp-directory-browsing-enabled
            app.UseFileServer(new FileServerOptions { EnableDirectoryBrowsing = false });
        }
    }
}

// ---- Adversarial cases ----
public class Adv5DirectoryBrowsingEnabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public void Adv5Dir1(IApplicationBuilder app) {
    // ruleid: csharp-directory-browsing-enabled
    app.UseDirectoryBrowser(); }
  public void Adv5Dir2(IApplicationBuilder app) {
    // ruleid: csharp-directory-browsing-enabled
    app.UseFileServer(new FileServerOptions { EnableDirectoryBrowsing = true }); }
  public void Adv5Dir3(IApplicationBuilder app) {
    // ok: csharp-directory-browsing-enabled
    app.UseFileServer(new FileServerOptions { EnableDirectoryBrowsing = false }); app.UseStaticFiles(); }
}
