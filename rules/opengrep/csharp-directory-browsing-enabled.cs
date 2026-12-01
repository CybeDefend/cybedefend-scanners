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
