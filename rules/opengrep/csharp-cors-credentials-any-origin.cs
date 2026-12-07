// Annotated test file for csharp-cors-credentials-any-origin. Deliberately vulnerable: do not run.
using Microsoft.Extensions.DependencyInjection;

namespace Samples
{
    public static class Cors
    {
        public static void Configure(IServiceCollection services)
        {
            services.AddCors(options =>
            {
                options.AddPolicy("open", policy =>
                    // ruleid: csharp-cors-credentials-any-origin
                    policy.SetIsOriginAllowed(origin => true)
                          .AllowAnyHeader()
                          .AllowAnyMethod()
                          .AllowCredentials());

                options.AddPolicy("open2", policy =>
                    // ruleid: csharp-cors-credentials-any-origin
                    policy.AllowCredentials().AllowAnyHeader().SetIsOriginAllowed(_ => true));

                options.AddPolicy("listed", policy =>
                    // ok: csharp-cors-credentials-any-origin
                    policy.WithOrigins("https://app.example.com").AllowAnyHeader().AllowCredentials());

                options.AddPolicy("checked", policy =>
                    // ok: csharp-cors-credentials-any-origin
                    policy.SetIsOriginAllowed(origin => origin.EndsWith(".example.com")).AllowCredentials());

                options.AddPolicy("public", policy =>
                    // ok: csharp-cors-credentials-any-origin
                    policy.SetIsOriginAllowed(origin => true).AllowAnyHeader());
            });
        }
    }
}

// ---- Adversarial cases ----
public class Adv5CorsCredentialsAnyOriginController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Cors1(IApplicationBuilder app) {
    // ruleid: csharp-cors-credentials-any-origin
    app.UseCors(b => b.SetIsOriginAllowed(_ => true).AllowCredentials().AllowAnyHeader()); }
  void Adv5Cors2(IApplicationBuilder app) {
    // ok: csharp-cors-credentials-any-origin
    app.UseCors(b => b.WithOrigins("https://app.example.com").AllowCredentials()); }
  void Adv5Cors3(IApplicationBuilder app) {
    // ok: csharp-cors-credentials-any-origin
    app.UseCors(b => b.AllowAnyOrigin().AllowAnyHeader()); }
  void Adv5Cors4(Microsoft.AspNetCore.Cors.Infrastructure.CorsPolicyBuilder b) {
    // ruleid: csharp-cors-credentials-any-origin
    b.SetIsOriginAllowed(origin => true).AllowAnyMethod().AllowCredentials(); }
}
