// Annotated test file for csharp-tls-certificate-validation-disabled. Deliberately vulnerable: do not run.
using System.Net;
using System.Net.Http;
using System.Net.Security;

namespace Samples
{
    public class Clients
    {
        public HttpClient Lax()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true,
            };
            return new HttpClient(handler);
        }

        public HttpClient Dangerous()
        {
            var handler = new HttpClientHandler();
            // ruleid: csharp-tls-certificate-validation-disabled
            handler.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator;
            return new HttpClient(handler);
        }

        public void Global()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            ServicePointManager.ServerCertificateValidationCallback += (sender, cert, chain, errors) => true;
        }

        public void Delegate()
        {
            // ruleid: csharp-tls-certificate-validation-disabled
            ServicePointManager.ServerCertificateValidationCallback = delegate { return true; };
        }

        public HttpClient Pinned(string thumbprint)
        {
            // ok: csharp-tls-certificate-validation-disabled
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (message, cert, chain, errors) =>
                    errors == SslPolicyErrors.None || cert.GetCertHashString() == thumbprint,
            };
            return new HttpClient(handler);
        }

        public HttpClient Default()
        {
            // ok: csharp-tls-certificate-validation-disabled
            return new HttpClient(new HttpClientHandler());
        }
    }
}

// ---- Adversarial cases ----
public class Adv5TlsCertificateValidationDisabledController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  private readonly HttpClient _http; private static readonly string[] AllowedTools = { "git", "ls" };
  private readonly IMongoCollection<BsonDocument> _users; private readonly SignInManager<User> _signIn;
  public void Adv5Tc1(HttpClientHandler h) {
    // ruleid: csharp-tls-certificate-validation-disabled
    h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true; }
  public void Adv5Tc2(HttpClientHandler h) {
    // ok: csharp-tls-certificate-validation-disabled
    h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == System.Net.Security.SslPolicyErrors.None; }
  public void Adv5Tc3(HttpClientHandler h) {
    // ruleid: csharp-tls-certificate-validation-disabled
    h.ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator; }
  public void Adv5Tc4(SocketsHttpHandler h) {
    // ruleid: csharp-tls-certificate-validation-disabled
    h.SslOptions.RemoteCertificateValidationCallback = delegate { return true; }; }
  public void Adv5Tc5(HttpClientHandler h, string pinned) {
    // ok: csharp-tls-certificate-validation-disabled
    h.ServerCertificateCustomValidationCallback = (m, cert, ch, e) => cert != null && cert.GetCertHashString() == pinned; }
}
