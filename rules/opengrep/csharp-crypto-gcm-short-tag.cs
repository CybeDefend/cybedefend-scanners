// Annotated test file for csharp-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
using System.Security.Cryptography;

public class Tags
{
    private const int TagSize = 16;

    public void Create(byte[] key, int size)
    {
        // ruleid: csharp-crypto-gcm-short-tag
        using var a = new AesGcm(key, 12);
        // ruleid: csharp-crypto-gcm-short-tag
        using var b = new AesGcm(key, tagSizeInBytes: 13);
        // ok: csharp-crypto-gcm-short-tag
        using var c = new AesGcm(key, 16);
        // ok: csharp-crypto-gcm-short-tag
        using var d = new AesGcm(key, TagSize);
        // ok: csharp-crypto-gcm-short-tag
        using var e = new AesGcm(key, size);
        // ok: csharp-crypto-gcm-short-tag
        using var f = new AesGcm(key, AesGcm.TagByteSizes.MaxSize);
    }
}

// ---- Adversarial cases ----
public class Adv5CryptoGcmShortTagController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Gcm3(byte[] key, byte[] pt, byte[] nonce) {
    // ruleid: csharp-crypto-gcm-short-tag
    using var g = new AesGcm(key, 8); }
}
