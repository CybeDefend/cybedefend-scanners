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
