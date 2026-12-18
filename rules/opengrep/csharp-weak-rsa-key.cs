// Annotated test file for csharp-weak-rsa-key. Deliberately vulnerable: do not run.
using System.Security.Cryptography;

namespace Samples
{
    public class Keys
    {
        private const int KeyBits = 3072;

        public RSA Weak()
        {
            // ruleid: csharp-weak-rsa-key
            return RSA.Create(1024);
        }

        public RSACryptoServiceProvider WeakCsp()
        {
            // ruleid: csharp-weak-rsa-key
            return new RSACryptoServiceProvider(512);
        }

        public RSA WeakSize()
        {
            var rsa = RSA.Create();
            // ruleid: csharp-weak-rsa-key
            rsa.KeySize = 1024;
            return rsa;
        }

        public RSA Strong()
        {
            // ok: csharp-weak-rsa-key
            return RSA.Create(2048);
        }

        public RSA StrongConst()
        {
            // ok: csharp-weak-rsa-key
            return RSA.Create(KeyBits);
        }

        public RSA Configured(int bits)
        {
            // ok: csharp-weak-rsa-key
            return RSA.Create(bits);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5WeakRsaKeyController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Rsa1() {
    // ruleid: csharp-weak-rsa-key
    var r = new RSACryptoServiceProvider(1024); }
  void Adv5Rsa2() {
    // ruleid: csharp-weak-rsa-key
    var r = RSA.Create(512); }
  void Adv5Rsa3() {
    // ok: csharp-weak-rsa-key
    var r = RSA.Create(2048); }
  void Adv5Rsa4() {
    // ruleid: csharp-weak-rsa-key
    var r = RSA.Create(); r.KeySize = 1024; }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
public class ObjectInitializerKeys
{
    public void Run()
    {
        // ruleid: csharp-weak-rsa-key
        var weak = new RSACryptoServiceProvider(1024) { PersistKeyInCsp = false };
        // ok: csharp-weak-rsa-key
        var strong = new RSACryptoServiceProvider(3072) { PersistKeyInCsp = false };
    }
}
