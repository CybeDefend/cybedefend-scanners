// Annotated test file for csharp-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
using System;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

public class WebhookController : ControllerBase
{
    private readonly string _apiKey;

    public bool GitHub(HttpRequest request, byte[] body, byte[] secret)
    {
        var signature = request.Headers["X-Hub-Signature-256"].ToString();
        using var hmac = new HMACSHA256(secret);
        var expected = "sha256=" + Convert.ToHexString(hmac.ComputeHash(body)).ToLowerInvariant();
        // ruleid: csharp-timing-unsafe-secret-comparison
        return signature == expected;
    }

    public bool Raw(HMACSHA256 hmac, byte[] body, byte[] provided)
    {
        // ruleid: csharp-timing-unsafe-secret-comparison
        return hmac.ComputeHash(body).SequenceEqual(provided);
    }

    public bool ApiKey(HttpRequest request)
    {
        // ruleid: csharp-timing-unsafe-secret-comparison
        return string.Equals(request.Headers["X-Api-Key"], _apiKey, StringComparison.Ordinal);
    }

    public bool Reset(User user, string token)
    {
        // ruleid: csharp-timing-unsafe-secret-comparison
        return user.ResetToken.Equals(token);
    }

    public bool Computed(string computedSignature, string header)
    {
        // ruleid: csharp-timing-unsafe-secret-comparison
        return computedSignature != header;
    }

    // --- safe shapes ---

    public bool Safe(byte[] expectedMac, string header)
    {
        // ok: csharp-timing-unsafe-secret-comparison
        return CryptographicOperations.FixedTimeEquals(expectedMac, Encoding.UTF8.GetBytes(header));
    }

    public bool Metadata(string token, string tokenType, string signature)
    {
        // ok: csharp-timing-unsafe-secret-comparison
        if (token == null) return false;
        // ok: csharp-timing-unsafe-secret-comparison
        if (tokenType == "Bearer") return true;
        // ok: csharp-timing-unsafe-secret-comparison
        if (signature == string.Empty) return false;
        // ok: csharp-timing-unsafe-secret-comparison
        return signature.Length == 64;
    }

    public User FindByApiKey(AppDbContext db, string apiKey)
    {
        // ok: csharp-timing-unsafe-secret-comparison
        return db.Users.FirstOrDefault(u => u.ApiKey == apiKey);
    }

    public bool Checksum(byte[] digest, byte[] expectedDigest)
    {
        // ok: csharp-timing-unsafe-secret-comparison
        return digest.SequenceEqual(expectedDigest);
    }

    public bool Changed(string oldToken, string accessToken)
    {
        // ok: csharp-timing-unsafe-secret-comparison
        return accessToken != oldToken;
    }
}

// ---- Adversarial cases ----
public class Adv5TimingUnsafeSecretComparisonController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  bool Adv5Tim1(string providedSignature, string expectedSignature) {
    // ruleid: csharp-timing-unsafe-secret-comparison
    return providedSignature == expectedSignature; }
  bool Adv5Tim2(byte[] a, byte[] expectedHmac) {
    // ok: csharp-timing-unsafe-secret-comparison
    return CryptographicOperations.FixedTimeEquals(a, expectedHmac); }
  bool Adv5Tim3(string apiKey, string configuredApiKey) {
    // ruleid: csharp-timing-unsafe-secret-comparison
    return apiKey.Equals(configuredApiKey); }
  bool Adv5Tim4(string tokenType) {
    // ok: csharp-timing-unsafe-secret-comparison
    return tokenType == "Bearer"; }
  bool Adv5Tim5(byte[] mac, byte[] computedHmac) {
    // ruleid: csharp-timing-unsafe-secret-comparison
    return mac.SequenceEqual(computedHmac); }
}

// ---- Adversarial cases: stored data, link builders, static helpers ----
public class Adv5TimingUnsafeSecretComparisonBController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  bool Adv5Sig(Blob blob, Progress progress) {
    // ok: csharp-timing-unsafe-secret-comparison
    return blob.SignaturesNeeded != progress.SignaturesNeeded || blob.SignaturesTotal != progress.SignaturesTotal; }
}
