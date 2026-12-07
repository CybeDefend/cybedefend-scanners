// Annotated test file for csharp-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

public class TokenSealer
{
    private static readonly byte[] SharedNonce = RandomNumberGenerator.GetBytes(12);
    private readonly AesGcm _gcm;

    public byte[] ZeroNonce(byte[] key, byte[] plaintext)
    {
        using var aes = new AesGcm(key, 16);
        var nonce = new byte[12];
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        // ruleid: csharp-crypto-gcm-nonce-reuse
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        return ciphertext;
    }

    public void InlineZero(AesGcm aesGcm, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        // ruleid: csharp-crypto-gcm-nonce-reuse
        aesGcm.Encrypt(new byte[12], plaintext, ciphertext, tag);
    }

    public void Literal(byte[] key, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        using (ChaCha20Poly1305 cipher = new ChaCha20Poly1305(key))
        {
            // ruleid: csharp-crypto-gcm-nonce-reuse
            cipher.Encrypt(Encoding.UTF8.GetBytes("fixed-nonce!"), plaintext, ciphertext, tag);
        }
    }

    public void StaticField(byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        // ruleid: csharp-crypto-gcm-nonce-reuse
        _gcm.Encrypt(SharedNonce, plaintext, ciphertext, tag);
    }

    // --- safe shapes ---

    public byte[] RandomNonce(byte[] key, byte[] plaintext)
    {
        using var aes = new AesGcm(key, 16);
        var nonce = new byte[AesGcm.NonceByteSizes.MaxSize];
        RandomNumberGenerator.Fill(nonce);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[16];
        // ok: csharp-crypto-gcm-nonce-reuse
        aes.Encrypt(nonce, plaintext, ciphertext, tag);
        return ciphertext;
    }

    public void Counter(AesGcm aesGcm, ulong seq, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4), seq);
        // ok: csharp-crypto-gcm-nonce-reuse
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }

    public void Copied(AesGcm aesGcm, byte[] header, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        var nonce = new byte[12];
        Buffer.BlockCopy(header, 0, nonce, 0, 12);
        // ok: csharp-crypto-gcm-nonce-reuse
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }

    public void Decrypt(AesGcm aesGcm, byte[] nonce, byte[] ciphertext, byte[] tag, byte[] plaintext)
    {
        // ok: csharp-crypto-gcm-nonce-reuse
        aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
    }

    public void OtherEncrypt(Rsa rsa, byte[] data)
    {
        var buffer = new byte[256];
        // ok: csharp-crypto-gcm-nonce-reuse
        rsa.Encrypt(buffer, data, buffer, buffer);
    }

    public void Parameter(AesGcm aesGcm, byte[] nonce, byte[] plaintext, byte[] ciphertext, byte[] tag)
    {
        // ok: csharp-crypto-gcm-nonce-reuse
        aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
    }
}

// ---- Adversarial cases ----
public class Adv5CryptoGcmNonceReuseController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Gcm1(byte[] key, byte[] pt) {
    // ruleid: csharp-crypto-gcm-nonce-reuse
    var nonce = new byte[12]; using var g = new AesGcm(key); g.Encrypt(nonce, pt, new byte[pt.Length], new byte[16]); }
  void Adv5Gcm2(byte[] key, byte[] pt) {
    // ok: csharp-crypto-gcm-nonce-reuse
    var nonce = RandomNumberGenerator.GetBytes(12); using var g = new AesGcm(key, 16); g.Encrypt(nonce, pt, new byte[pt.Length], new byte[16]); }
}
