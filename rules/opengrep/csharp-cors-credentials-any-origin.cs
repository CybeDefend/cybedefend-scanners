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
