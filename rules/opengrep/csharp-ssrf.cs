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
