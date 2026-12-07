// Annotated test file for csharp-hardcoded-crypto-key. Deliberately vulnerable: do not run.
using System;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Configuration;

public class Protector
{
    private const string EncryptionKey = "0123456789abcdef0123456789abcdef";
    private static readonly byte[] MacKey = { 1, 2, 3, 4, 5, 6, 7, 8 };
    private readonly IConfiguration _config;

    public Protector(IConfiguration config) { _config = config; }

    public byte[] Literal(byte[] data)
    {
        using var aes = Aes.Create();
        // ruleid: csharp-hardcoded-crypto-key
        aes.Key = Encoding.UTF8.GetBytes("my-secret-key-123456789012345678");
        return aes.EncryptCbc(data, new byte[16]);
    }

    public ICryptoTransform Constant()
    {
        using var aes = Aes.Create();
        // ruleid: csharp-hardcoded-crypto-key
        return aes.CreateEncryptor(Encoding.ASCII.GetBytes(EncryptionKey), aes.IV);
    }

    public byte[] Mac(byte[] data)
    {
        // A fixed HMAC key is often a domain-separation label, not a secret: not reported.
        // ok: csharp-hardcoded-crypto-key
        using var h = new HMACSHA256(Encoding.UTF8.GetBytes("webhook-signing-secret"));
        return h.ComputeHash(data);
    }

    public AesGcm Gcm()
    {
        // ruleid: csharp-hardcoded-crypto-key
        return new AesGcm(Convert.FromBase64String("q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA="), 16);
    }

    public byte[] StaticBytes(byte[] data)
    {
        using var aes = Aes.Create();
        // ruleid: csharp-hardcoded-crypto-key
        aes.Key = MacKey;
        return aes.EncryptEcb(data, PaddingMode.PKCS7);
    }

    public byte[] FromConfig(byte[] data)
    {
        using var aes = Aes.Create();
        // ok: csharp-hardcoded-crypto-key
        aes.Key = Convert.FromBase64String(_config["Crypto:Key"]);
        return aes.EncryptCbc(data, aes.IV);
    }

    public byte[] Generated(byte[] data)
    {
        using var aes = Aes.Create();
        // ok: csharp-hardcoded-crypto-key
        aes.Key = RandomNumberGenerator.GetBytes(32);
        // ok: csharp-hardcoded-crypto-key
        aes.GenerateKey();
        return aes.EncryptCbc(data, aes.IV);
    }

    public byte[] Param(byte[] key, byte[] data)
    {
        // ok: csharp-hardcoded-crypto-key
        using var h = new HMACSHA256(key);
        return h.ComputeHash(data);
    }
}

public class Settings
{
    private const string ThemeSetting = "ui.theme";

    public void Save(SettingEntry entry)
    {
        // ok: csharp-hardcoded-crypto-key
        entry.Key = ThemeSetting;
    }
}

// ---- Adversarial cases ----
public class Adv5HardcodedCryptoKeyController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Key1(byte[] data) {
    // ruleid: csharp-hardcoded-crypto-key
    var aes = Aes.Create(); aes.Key = Encoding.UTF8.GetBytes("0123456789abcdef"); }
  void Adv5Key2(byte[] data) {
    // ruleid: csharp-hardcoded-crypto-key
    var key = new byte[] { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 }; var aes = Aes.Create(); aes.Key = key; }
  void Adv5Key3(byte[] data, IConfiguration cfg) {
    // ok: csharp-hardcoded-crypto-key
    var aes = Aes.Create(); aes.Key = Convert.FromBase64String(cfg["Crypto:Key"]); }
  void Adv5Key5(byte[] data) {
    // ruleid: csharp-hardcoded-crypto-key
    var aes = Aes.Create(); var enc = aes.CreateEncryptor(Encoding.UTF8.GetBytes("0123456789abcdef"), new byte[16]); }
}
