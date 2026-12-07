// Annotated test file for csharp-weak-rsa-padding. Deliberately vulnerable: do not run.
using System.Security.Cryptography;

namespace Samples
{
    public class Crypto
    {
        public byte[] Wrap(RSA rsa, byte[] key)
        {
            // ruleid: csharp-weak-rsa-padding
            return rsa.Encrypt(key, RSAEncryptionPadding.Pkcs1);
        }

        public byte[] Unwrap(RSA rsa, byte[] blob)
        {
            // ruleid: csharp-weak-rsa-padding
            return rsa.Decrypt(blob, RSAEncryptionPadding.Pkcs1);
        }

        public byte[] Legacy(byte[] data)
        {
            using var provider = new RSACryptoServiceProvider(2048);
            // ruleid: csharp-weak-rsa-padding
            return provider.Encrypt(data, false);
        }

        public byte[] LegacyDecrypt(RSACryptoServiceProvider provider, byte[] data)
        {
            // ruleid: csharp-weak-rsa-padding
            return provider.Decrypt(data, false);
        }

        public byte[] Exchange(RSA rsa, byte[] secret)
        {
            // ruleid: csharp-weak-rsa-padding
            var formatter = new RSAPKCS1KeyExchangeFormatter(rsa);
            return formatter.CreateKeyExchange(secret);
        }

        public byte[] Oaep(RSA rsa, byte[] key)
        {
            // ok: csharp-weak-rsa-padding
            return rsa.Encrypt(key, RSAEncryptionPadding.OaepSHA256);
        }

        public byte[] LegacyOaep(RSACryptoServiceProvider provider, byte[] data)
        {
            // ok: csharp-weak-rsa-padding
            return provider.Encrypt(data, true);
        }

        public byte[] Sign(RSA rsa, byte[] data)
        {
            // PKCS#1 v1.5 signatures are a different scheme and are not reported here.
            // ok: csharp-weak-rsa-padding
            return rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }

        public string Other(Cipher cipher, string text)
        {
            // An unrelated Encrypt method with a boolean flag.
            // ok: csharp-weak-rsa-padding
            return cipher.Encrypt(text, false);
        }
    }
}

// ---- Adversarial cases ----
public class Adv5WeakRsaPaddingController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Rsa5(RSA rsa, byte[] d) {
    // ruleid: csharp-weak-rsa-padding
    rsa.Encrypt(d, RSAEncryptionPadding.Pkcs1); }
  void Adv5Rsa6(RSA rsa, byte[] d) {
    // ok: csharp-weak-rsa-padding
    rsa.Encrypt(d, RSAEncryptionPadding.OaepSHA256); }
  void Adv5Rsa7(RSACryptoServiceProvider rsa, byte[] d) {
    // ruleid: csharp-weak-rsa-padding
    rsa.Encrypt(d, false); }
}
