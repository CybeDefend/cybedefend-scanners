// Annotated test file for csharp-mcp-tool-ssrf. Deliberately vulnerable: do not run.
using System.ComponentModel;
using System.Net.Http;
using System.Net.Http.Json;
using ModelContextProtocol.Server;

[McpServerToolType]
public static class WebTools
{
    private static readonly HashSet<string> AllowedHosts = new() { "docs.example.com" };

    [McpServerTool, Description("Fetch a URL")]
    public static async Task<string> Fetch(HttpClient client, string url)
    {
        // ruleid: csharp-mcp-tool-ssrf
        return await client.GetStringAsync(url);
    }

    [McpServerTool, Description("Call a webhook")]
    public static async Task<string> Hook(HttpClient httpClient, string host)
    {
        // ruleid: csharp-mcp-tool-ssrf
        var resp = await httpClient.PostAsync($"http://{host}/hook", null);
        return resp.StatusCode.ToString();
    }

    [McpServerTool, Description("Send a request")]
    public static HttpRequestMessage Request(string target)
    {
        // ruleid: csharp-mcp-tool-ssrf
        return new HttpRequestMessage(HttpMethod.Get, target);
    }

    [McpServerTool, Description("Weather alerts")]
    public static async Task<string> GetAlerts(HttpClient client, string state)
    {
        // A relative path on a client with a fixed BaseAddress.
        // ok: csharp-mcp-tool-ssrf
        var doc = await client.GetStringAsync($"/alerts/active/area/{state}");
        return doc;
    }

    [McpServerTool, Description("Forecast for a point")]
    public static async Task<string> Point(HttpClient client, string lat, string lon)
    {
        var pointUrl = string.Create(CultureInfo.InvariantCulture, $"/points/{lat},{lon}");
        // ok: csharp-mcp-tool-ssrf
        return await client.GetStringAsync(pointUrl);
    }

    [McpServerTool, Description("Forecast")]
    public static async Task<string> Forecast(HttpClient client, string lat)
    {
        // ok: csharp-mcp-tool-ssrf
        return await client.GetStringAsync("https://api.weather.gov/points/" + Uri.EscapeDataString(lat));
    }

    [McpServerTool, Description("Allowed hosts only")]
    public static async Task<string> Allowed(HttpClient client, string url)
    {
        var uri = new Uri(url);
        if (!AllowedHosts.Contains(uri.Host))
        {
            throw new ArgumentException("host not allowed");
        }
        // ok: csharp-mcp-tool-ssrf
        return await client.GetStringAsync(uri);
    }

    public static async Task<string> NotATool(HttpClient client, string url)
    {
        // ok: csharp-mcp-tool-ssrf
        return await client.GetStringAsync(url);
    }
}

// ---- Adversarial cases ----
public class Adv5McpToolSsrfController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  [McpServerTool]
  public async Task<string> Adv5McpSsrf1(string url) {
    // ruleid: csharp-mcp-tool-ssrf
    return await _http.GetStringAsync(url); }
  [McpServerTool]
  public async Task<string> Adv5McpSsrf2(string city) {
    // ok: csharp-mcp-tool-ssrf
    return await _http.GetStringAsync("https://api.weather.example/v1/" + Uri.EscapeDataString(city)); }
  [McpServerTool]
  public async Task<string> Adv5McpSsrf3(string host) {
    // ruleid: csharp-mcp-tool-ssrf
    return await _http.GetStringAsync($"http://{host}/health"); }
}

// --- Flows that cross a method or a class (cross-file analysis) ---
[McpServerToolType]
public static class McpToolSsrfFlowTools
{
    // The tool argument is handed to another method of the class.
    [McpServerTool, Description("Cross-method flow")]
    public static string ViaMethod(string input)
    {
        return Inner(input);
    }

    private static string Inner(string value)
    {
        // ruleid: csharp-mcp-tool-ssrf
        var body = httpClient.GetStringAsync(value).Result;
        return "done";
    }

    // The tool argument is handed to another class.
    [McpServerTool, Description("Cross-class flow")]
    public static string ViaClass(string input)
    {
        return McpToolSsrfWorker.Run(input);
    }

    // A helper that returns a constant drops the tool argument.
    [McpServerTool, Description("Constant helper")]
    public static string ViaConstant(string input)
    {
        var constant = Constant(input);
        // ok: csharp-mcp-tool-ssrf
        var body = httpClient.GetStringAsync(constant).Result;
        return "done";
    }

    private static string Constant(string s)
    {
        return "fixed";
    }
}

public static class McpToolSsrfWorker
{
    public static string Run(string value)
    {
        // ruleid: csharp-mcp-tool-ssrf
        var body = httpClient.GetStringAsync(value).Result;
        return "done";
    }
}
