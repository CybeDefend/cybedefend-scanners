using Flurl.Http;
// Annotated test file for csharp-ssrf. Deliberately vulnerable: do not run.
using System;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace Samples
{
    public class ProxyController : ControllerBase
    {
        private readonly HttpClient _httpClient;
        private readonly IHttpClientFactory _factory;
        private readonly IDistributedCache _cache;

        [HttpGet("fetch")]
        public async Task<IActionResult> Fetch(string url)
        {
            // ruleid: csharp-ssrf
            var body = await _httpClient.GetStringAsync(url);
            return Ok(body);
        }

        [HttpPost("hook")]
        public async Task<IActionResult> Hook([FromBody] WebhookTest test)
        {
            var client = _factory.CreateClient();
            // ruleid: csharp-ssrf
            var resp = await client.PostAsync(test.Url, null);
            return Ok((int)resp.StatusCode);
        }

        public async Task<IActionResult> Message(string target)
        {
            // ruleid: csharp-ssrf
            var req = new HttpRequestMessage(HttpMethod.Get, new Uri(target));
            var resp = await _httpClient.SendAsync(req);
            return Ok();
        }

        public IActionResult Legacy()
        {
            string feed = Request.Query["feed"];
            // ruleid: csharp-ssrf
            var request = WebRequest.Create(feed);
            return Ok();
        }

        public IActionResult WebClientDownload(string host)
        {
            using var wc = new WebClient();
            // ruleid: csharp-ssrf
            var data = wc.DownloadString("http://" + host + "/status");
            return Ok(data);
        }

        public async Task<IActionResult> Interpolated(string domain)
        {
            // ruleid: csharp-ssrf
            var s = await _httpClient.GetStringAsync($"https://{domain}/api/info");
            return Ok(s);
        }

        public async Task<IActionResult> FixedHost(string user)
        {
            // ok: csharp-ssrf
            var s = await _httpClient.GetStringAsync("https://api.github.com/users/" + Uri.EscapeDataString(user));
            return Ok(s);
        }

        public async Task<IActionResult> FixedHostInterpolated(string id)
        {
            // ok: csharp-ssrf
            var s = await _httpClient.GetStringAsync($"https://api.example.com/items/{id}");
            return Ok(s);
        }

        public async Task<IActionResult> RelativeToBase(string id)
        {
            // The client has a fixed BaseAddress; the value only fills a path segment.
            // ok: csharp-ssrf
            var s = await _httpClient.GetStringAsync($"api/items/{id}");
            return Ok(s);
        }

        public async Task<IActionResult> Cache(string key)
        {
            // IDistributedCache.GetAsync takes a cache key, not a URL.
            // ok: csharp-ssrf
            var v = await _cache.GetAsync(key);
            return Ok(v);
        }

        public async Task<IActionResult> Numeric(int id)
        {
            // ok: csharp-ssrf
            var s = await _httpClient.GetStringAsync("https://api.example.com/v1/" + id);
            return Ok(s);
        }
    }

    public class Poller
    {
        private readonly HttpClient _httpClient;

        public Task<string> Poll(string endpoint)
        {
            // Not request data: the endpoint comes from configuration.
            // ok: csharp-ssrf
            return _httpClient.GetStringAsync(endpoint);
        }
    }

    public static class WebhookEndpoints
    {
        public static void Map(WebApplication app, HttpClient http)
        {
            app.MapPost("/hooks/test", async ([FromBody] HookDto hook) =>
            {
                // ruleid: csharp-ssrf
                await http.PostAsync(hook.Url, null);
            });
            app.MapGet("/proxy", async (HttpRequest request) =>
            {
                // ruleid: csharp-ssrf
                return await http.GetStringAsync(request.Query["u"].ToString());
            });
            app.MapGet("/status", async ([FromQuery] int code) =>
                // ok: csharp-ssrf
                await http.GetStringAsync("https://status.example.com/" + code));
        }
    }

    public static class FetchFunction
    {
        [Function("Fetch")]
        public static async Task<HttpResponseData> Run([HttpTrigger(AuthorizationLevel.Anonymous, "get")] HttpRequestData req, HttpClient http)
        {
            var target = await req.ReadAsStringAsync();
            // ruleid: csharp-ssrf
            await http.GetAsync(target);
            return req.CreateResponse();
        }
    }
}

// ---- Adversarial cases ----
public class Adv5SsrfController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  [HttpGet] public async Task<IActionResult> Adv5Ssrf1(string url) {
    // ruleid: csharp-ssrf
    return Ok(await _client.GetStringAsync(url)); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf2(string url) {
    // ruleid: csharp-ssrf
    return Ok(await http.GetStringAsync(url)); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf3(string url) {
    // ruleid: csharp-ssrf
    var c = _factory.CreateClient(); return Ok(await c.GetAsync(new Uri(url))); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf4(string id) {
    // ok: csharp-ssrf
    return Ok(await _client.GetStringAsync("https://api.example.com/items/" + id)); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf5(string url) {
    // ruleid: csharp-ssrf
    var req = new HttpRequestMessage(HttpMethod.Get, url); return Ok(await _client.SendAsync(req)); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf6(string host) {
    // ruleid: csharp-ssrf
    return Ok(await _client.GetStringAsync($"https://{host}/status")); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf7(string url) {
    var u = new Uri(url); if (u.Host != "api.example.com") return BadRequest();
    // ok: csharp-ssrf
    return Ok(await _client.GetStringAsync(u)); }
  [HttpGet] public async Task<IActionResult> Adv5Ssrf8(string url) {
    // ruleid: csharp-ssrf
    var c = new HttpClient(); c.BaseAddress = new Uri(url); return Ok(await c.GetStringAsync("/x")); }
  [HttpGet] public IActionResult Adv5Ssrf9(string url) {
    // ruleid: csharp-ssrf
    using var wc = new System.Net.WebClient(); return Ok(wc.DownloadString(url)); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
namespace CrossMethodSamples
{
    public class SsrfFlowController : Controller
    {
        private readonly ISsrfService _ssrfService;

        // The request value is handed to a private method of the controller.
        public IActionResult ViaPrivateMethod(string input)
        {
            RunPrivate(input);
            return Ok();
        }

        private void RunPrivate(string value)
        {
            // ruleid: csharp-ssrf
            var body = _httpClient.GetStringAsync(value).Result;
        }

        // The request value is handed to an injected service, declared by its interface.
        public IActionResult ViaService(string input)
        {
            _ssrfService.Apply(input);
            return Ok();
        }

        // Two calls deep: controller -> service -> static helper.
        public IActionResult ViaTwoCalls(string input)
        {
            _ssrfService.Forward(input);
            return Ok();
        }

        // A helper that returns its argument keeps the taint.
        public IActionResult ViaIdentity(string input)
        {
            var same = Unchanged(input);
            // ruleid: csharp-ssrf
            var body = _httpClient.GetStringAsync(same).Result;
            return Ok();
        }

        private static string Unchanged(string s)
        {
            return s;
        }

        // A helper that returns a constant, whatever it was given, drops it.
        public IActionResult ViaConstant(string input)
        {
            var constant = Constant(input);
            // ok: csharp-ssrf
            var body = _httpClient.GetStringAsync(constant).Result;
            return Ok();
        }

        private static string Constant(string s)
        {
            return "fixed";
        }

        // The called method converts the value to a number first.
        public IActionResult ViaParsed(string input)
        {
            RunParsed(input);
            return Ok();
        }

        private void RunParsed(string value)
        {
            var number = int.Parse(value);
            // ok: csharp-ssrf
            var body = _httpClient.GetStringAsync(number).Result;
        }

        // The record the service looked up is stored data, but the flow into the
        // lookup itself is followed.
        public IActionResult ViaLookup(string input)
        {
            var record = _ssrfService.FindRecord(input);
            // ok: csharp-ssrf
            var body = _httpClient.GetStringAsync(record.Name).Result;
            return Ok();
        }
    }

    public interface ISsrfService
    {
        void Apply(string value);
        void Forward(string value);
        Record FindRecord(string key);
    }

    public class SsrfService : ISsrfService
    {
        public void Apply(string value)
        {
            // ruleid: csharp-ssrf
            var body = _httpClient.GetStringAsync(value).Result;
        }

        public void Forward(string value)
        {
            SsrfHelper.Run(value);
        }

        public Record FindRecord(string key)
        {
            // ruleid: csharp-ssrf
            var body = _httpClient.GetStringAsync(key).Result;
            return new Record();
        }
    }

    public static class SsrfHelper
    {
        public static void Run(string value)
        {
            // ruleid: csharp-ssrf
            var body = _httpClient.GetStringAsync(value).Result;
        }
    }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
public class ObjectInitializerController : Controller
{
    private readonly HttpClient _http;

    public async Task<IActionResult> Fetch(string url)
    {
        // ruleid: csharp-ssrf
        var request = new HttpRequestMessage(HttpMethod.Get, url) { Version = HttpVersion.Version20 };
        // ok: csharp-ssrf
        var fixedRequest = new HttpRequestMessage(HttpMethod.Get, "https://api.example.com/status") { Version = HttpVersion.Version20 };
        return Ok(await _http.SendAsync(fixedRequest));
    }
}

// --- Flurl: the request starts from the URL string ---
public class CoverUploadController : Controller
{
    private readonly IDirectoryService _directoryService;

    public async Task<ActionResult<string>> GetImageFromUrl(UploadUrlDto dto)
    {
        // ruleid: csharp-ssrf
        var path = await dto.Url
            .DownloadFileAsync(_directoryService.TempDirectory, "coverupload.png");
        return Ok(path);
    }

    public async Task<ActionResult<string>> Probe(string host)
    {
        // ruleid: csharp-ssrf
        var body = await ("https://" + host + "/status").WithTimeout(5).GetStringAsync();
        // ok: csharp-ssrf
        var version = await "https://api.example.com/version".GetStringAsync();
        return Ok(body + version);
    }
}

// A class that implements an interface named I...Controller is not an MVC
// controller: its parameters do not come from the request.
internal class InstallControllerImpl : IInstallController
{
    public bool IsAvailableLanguagePack(string cultureCode)
    {
        string downloadUrl = UpdateChecker.GetLanguageDownloadUrl(cultureCode);
        return !string.IsNullOrEmpty(downloadUrl);
    }
}

public static class UpdateChecker
{
    public static string GetLanguageDownloadUrl(string cultureCode)
    {
        string url = Settings.UpgradeUrl + "/languages.aspx";
        url += "&culture=" + cultureCode;
        // ok: csharp-ssrf
        var webReq = (HttpWebRequest)WebRequest.Create(url);
        return webReq.ToString();
    }
}

// File.OpenRead opens a local file: not a request sent by the server.
public class BackupManifestController : Controller
{
    public IActionResult Manifest(string path)
    {
        // ok: csharp-ssrf
        using var archiveStream = File.OpenRead(path);
        return Ok();
    }
}

// --- Flurl: a query value or a header on a fixed base URL ---
public class ProviderInfoController : Controller
{
    private const string ApiUrl = "https://plus.example.org";

    public async Task<ActionResult<string>> Info(string provider, string license)
    {
        // ok: csharp-ssrf
        var info = await (ApiUrl + "/api/v3/user-info")
            .WithHeader("x-license", license)
            .SetQueryParam("provider", provider)
            .GetStringAsync();
        return Ok(info);
    }

    public async Task<ActionResult<string>> InfoFrom(string baseUrl, string provider)
    {
        // ruleid: csharp-ssrf
        var info = await (baseUrl + "/api/v3/user-info")
            .SetQueryParam("provider", provider)
            .GetStringAsync();
        return Ok(info);
    }
}

// --- A URL parsed into an out parameter of Uri.TryCreate keeps the caller's text ---
namespace OutParameterSamples
{
    public class FeedProxyController : Controller
    {
        private readonly HttpClient _http = new HttpClient();

        public string Legacy(string url)
        {
            Uri requestUri;
            if (Uri.TryCreate(url, UriKind.Absolute, out requestUri))
            {
                using (var client = new WebClient())
                {
                    // ruleid: csharp-ssrf
                    return client.DownloadString(requestUri);
                }
            }
            return "";
        }

        public string OutVar(string url)
        {
            if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return "";
            // ruleid: csharp-ssrf
            return _http.GetStringAsync(uri).Result;
        }

        public string Relative(string path)
        {
            if (!Uri.TryCreate(new Uri("https://api.example.com/"), path, out var rel)) return "";
            // ruleid: csharp-ssrf
            return _http.GetStringAsync(rel).Result;
        }

        public string Typed(string url)
        {
            // An out declaration with its type (out Uri typed) is not linked to
            // the later reads of the variable by the engine.
            if (!Uri.TryCreate(url, UriKind.Absolute, out Uri typed)) return "";
            // todoruleid: csharp-ssrf
            return _http.GetStringAsync(typed).Result;
        }

        public string Fixed(string url)
        {
            if (!Uri.TryCreate("https://api.example.com/feed", UriKind.Absolute, out var fixedUri)) return "";
            // ok: csharp-ssrf
            return _http.GetStringAsync(fixedUri).Result;
        }
    }
}

// --- An HttpRequest class of the project, for the calls it makes ---
namespace NzbDrone.Common.Http.Dispatchers
{
    public class ManagedHttpDispatcher
    {
        private readonly HttpClient _client;
        public HttpResponseMessage GetResponse(HttpRequest request)
        {
            // ok: csharp-ssrf
            using var requestMessage = new HttpRequestMessage(request.Method, (Uri)request.Url);
            return _client.Send(requestMessage);
        }
    }
}
namespace MyApp.Web
{
    public class Proxy
    {
        private readonly HttpClient _client;
        public HttpResponseMessage Forward(HttpRequest request)
        {
            // ruleid: csharp-ssrf
            return _client.Send(new HttpRequestMessage(HttpMethod.Get, request.Query["u"].ToString()));
        }
    }
}

// --- A request factory of the application named for SSRF protection ---
namespace SafeClientSamples
{
    public class FontsController : Controller
    {
        public async Task<string> Fetch(string url)
        {
            // ok: csharp-ssrf
            return await FlurlConfiguration.CreateSafeRequest(url).GetStringAsync();
        }

        public async Task<string> FetchPlain(string url)
        {
            // ruleid: csharp-ssrf
            return await url.GetStringAsync();
        }
    }
}

// --- An HttpRequestMessage is the request an HttpClient sends ---
namespace RetrySamples
{
    public class RetryingHandler
    {
        private readonly HttpClient _client = new HttpClient();

        public Task<HttpResponseMessage> Retry(HttpRequestMessage message)
        {
            // ok: csharp-ssrf
            using var retryMessage = new HttpRequestMessage(message.Method, message.RequestUri);
            return _client.SendAsync(retryMessage);
        }
    }
}

namespace AbpSamples
{
    // ABP application services: every public method is an HTTP endpoint.
    public class ImportAppService : ApplicationService, IImportAppService
    {
        private readonly HttpClient _client = new HttpClient();

        public virtual async Task<string> FetchAsync(string url)
        {
            // ruleid: csharp-ssrf
            return await _client.GetStringAsync(url);
        }

        protected virtual async Task<string> FetchInternalAsync(string url)
        {
            // ok: csharp-ssrf
            return await _client.GetStringAsync(url);
        }
    }

    // CrudAppService and a module's own base are not recognised (cost).
    public class FeedAppService : CrudAppService<Feed, FeedDto, Guid>, IFeedAppService
    {
        private readonly HttpClient _client = new HttpClient();

        public virtual async Task<string> PreviewAsync(FeedInput input)
        {
            // todoruleid: csharp-ssrf
            return await _client.GetStringAsync(input.Url);
        }
    }

    public class FeedClient : FeedClientBase, IFeedClient
    {
        private readonly HttpClient _client = new HttpClient();

        public virtual async Task<string> PreviewAsync(string url)
        {
            // ok: csharp-ssrf
            return await _client.GetStringAsync(url);
        }
    }
}
