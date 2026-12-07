// Annotated test file for csharp-weak-tls-version. Deliberately vulnerable: do not run.
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Security.Authentication;

public class Clients
{
    public HttpClient Legacy()
    {
        var handler = new HttpClientHandler
        {
            // ruleid: csharp-weak-tls-version
            SslProtocols = SslProtocols.Tls | SslProtocols.Tls12,
        };
        return new HttpClient(handler);
    }

    public void Global()
    {
        // ruleid: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls11;
        // ruleid: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Ssl3;
    }

    public void Stream(SslStream stream)
    {
        // ruleid: csharp-weak-tls-version
        stream.AuthenticateAsClient("legacy.example.org", null, SslProtocols.Tls, false);
    }

    public HttpClient Modern()
    {
        var handler = new HttpClientHandler
        {
            // ok: csharp-weak-tls-version
            SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13,
        };
        // ok: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol = SecurityProtocolType.SystemDefault;
        return new HttpClient(handler);
    }

    public string Describe(SslStream stream)
    {
        // ok: csharp-weak-tls-version
        if (stream.SslProtocol == SslProtocols.Tls) return "legacy";
        switch (stream.SslProtocol)
        {
            // ok: csharp-weak-tls-version
            case SslProtocols.Tls11:
                return "old";
        }
        return "ok";
    }

    public void Disable()
    {
        // ok: csharp-weak-tls-version
        ServicePointManager.SecurityProtocol &= ~SecurityProtocolType.Tls;
    }
}

// ---- Adversarial cases ----
public class Adv5WeakTlsVersionController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public void Adv5Tl1(HttpClientHandler h) {
    // ruleid: csharp-weak-tls-version
    h.SslProtocols = SslProtocols.Tls | SslProtocols.Tls11 | SslProtocols.Tls12; }
  public void Adv5Tl2(HttpClientHandler h) {
    // ok: csharp-weak-tls-version
    h.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13; }
  public bool Adv5Tl3(SslStream s) {
    // ok: csharp-weak-tls-version
    return s.SslProtocol == SslProtocols.Tls; }
  public void Adv5Tl4() {
    // ruleid: csharp-weak-tls-version
    System.Net.ServicePointManager.SecurityProtocol = System.Net.SecurityProtocolType.Ssl3; }
}
