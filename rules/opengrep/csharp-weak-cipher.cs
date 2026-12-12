// Annotated test file for csharp-weak-cipher. Deliberately vulnerable: do not run.
using System.Security.Cryptography;

namespace Samples
{
    public class Crypto
    {
        public ICryptoTransform Des(byte[] key, byte[] iv)
        {
            // ruleid: csharp-weak-cipher
            var des = DES.Create();
            return des.CreateEncryptor(key, iv);
        }

        public ICryptoTransform TripleDes(byte[] key, byte[] iv)
        {
            // ruleid: csharp-weak-cipher
            using var tdes = new TripleDESCryptoServiceProvider();
            return tdes.CreateEncryptor(key, iv);
        }

        public ICryptoTransform Rc2()
        {
            // ruleid: csharp-weak-cipher
            return RC2.Create().CreateEncryptor();
        }

        public ICryptoTransform Ecb(byte[] key)
        {
            var aes = Aes.Create();
            // ruleid: csharp-weak-cipher
            aes.Mode = CipherMode.ECB;
            return aes.CreateEncryptor(key, null);
        }

        public byte[] EcbOneShot(Aes aes, byte[] data)
        {
            // ruleid: csharp-weak-cipher
            return aes.EncryptEcb(data, PaddingMode.PKCS7);
        }

        public byte[] Gcm(byte[] key, byte[] nonce, byte[] data, byte[] tag)
        {
            var cipher = new byte[data.Length];
            // ok: csharp-weak-cipher
            using var gcm = new AesGcm(key, 16);
            gcm.Encrypt(nonce, data, cipher, tag);
            return cipher;
        }

        public ICryptoTransform Cbc(byte[] key, byte[] iv)
        {
            var aes = Aes.Create();
            // ok: csharp-weak-cipher
            aes.Mode = CipherMode.CBC;
            return aes.CreateEncryptor(key, iv);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5WeakCipherController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5WeakCipher1() {
    // ruleid: csharp-weak-cipher
    var d = DES.Create(); }
  void Adv5WeakCipher2() {
    // ruleid: csharp-weak-cipher
    using var t = new TripleDESCryptoServiceProvider(); }
  void Adv5WeakCipher3() {
    // ruleid: csharp-weak-cipher
    var a = Aes.Create(); a.Mode = CipherMode.ECB; }
  void Adv5WeakCipher4() {
    // ok: csharp-weak-cipher
    var a = Aes.Create(); a.Mode = CipherMode.CBC; }
  void Adv5WeakCipher5() {
    // ruleid: csharp-weak-cipher
    var r = new RC2CryptoServiceProvider(); }
  void Adv5WeakCipher6() {
    // ruleid: csharp-weak-cipher
    using var a = new AesManaged { Mode = CipherMode.ECB }; }
  void Adv5WeakCipher7() {
    // ruleid: csharp-weak-cipher
    var d = System.Security.Cryptography.DES.Create(); }
}

// --- Sinks written with an object initializer: new T(args) { Property = value } ---
public class ObjectInitializerCiphers
{
    public void Run()
    {
        // ruleid: csharp-weak-cipher
        var des = new DESCryptoServiceProvider() { Mode = CipherMode.CBC };
        // ruleid: csharp-weak-cipher
        var tdes = new TripleDESCryptoServiceProvider { Mode = CipherMode.CBC };
    }
}
