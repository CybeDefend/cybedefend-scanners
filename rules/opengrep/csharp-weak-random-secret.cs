// Annotated test file for csharp-weak-random-secret. Deliberately vulnerable: do not run.
using System;
using System.Security.Cryptography;

namespace Samples
{
    public class Tokens
    {
        private const string Chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

        public string GenerateResetToken(int length)
        {
            var random = new Random();
            var buf = new char[length];
            for (int i = 0; i < length; i++)
            {
                // ruleid: csharp-weak-random-secret
                buf[i] = Chars[random.Next(Chars.Length)];
            }
            return new string(buf);
        }

        public int CreateOtp()
        {
            // ruleid: csharp-weak-random-secret
            return new Random().Next(100000, 999999);
        }

        public byte[] NewSalt()
        {
            var salt = new byte[16];
            // ruleid: csharp-weak-random-secret
            Random.Shared.NextBytes(salt);
            return salt;
        }

        public string GenerateApiKey()
        {
            // ok: csharp-weak-random-secret
            return Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        }

        public int PickColor()
        {
            // Not a secret.
            // ok: csharp-weak-random-secret
            return new Random().Next(0, 255);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5WeakRandomSecretController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Rnd1() {
    // ruleid: csharp-weak-random-secret
    var token = new Random().Next().ToString(); }
  void Adv5Rnd2() {
    // ruleid: csharp-weak-random-secret
    var rnd = new Random(); var resetCode = rnd.Next(100000, 999999); }
  void Adv5Rnd3() {
    // ok: csharp-weak-random-secret
    var token = RandomNumberGenerator.GetBytes(32); }
  void Adv5Rnd4() {
    // ok: csharp-weak-random-secret
    var jitter = new Random().Next(0, 100); }
  void Adv5Rnd5() {
    // ruleid: csharp-weak-random-secret
    var apiKey = Guid.NewGuid().ToString("N") + Random.Shared.Next(); }
  void Adv5Rnd6() {
    // ruleid: csharp-weak-random-secret
    var password = new string(Enumerable.Repeat("abc", 8).Select(s => s[Random.Shared.Next(s.Length)]).ToArray()); }
}
