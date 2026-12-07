// Annotated test file for csharp-weak-password-hash. Deliberately vulnerable: do not run.
using System.Security.Cryptography;
using System.Text;

namespace Samples
{
    public class Passwords
    {
        public byte[] HashMd5(string password)
        {
            using var md5 = MD5.Create();
            // ruleid: csharp-weak-password-hash
            return md5.ComputeHash(Encoding.UTF8.GetBytes(password));
        }

        public byte[] HashSha256(byte[] passwordBytes)
        {
            // ruleid: csharp-weak-password-hash
            return SHA256.HashData(passwordBytes);
        }

        public byte[] HashUser(User user)
        {
            // ruleid: csharp-weak-password-hash
            return SHA1.Create().ComputeHash(Encoding.UTF8.GetBytes(user.Password));
        }

        public byte[] Pbkdf2(string password, byte[] salt)
        {
            // ok: csharp-weak-password-hash
            return Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32);
        }

        public byte[] Checksum(byte[] content)
        {
            // A file checksum, not a password.
            // ok: csharp-weak-password-hash
            return SHA256.HashData(content);
        }

        public byte[] TokenHash(string resetToken)
        {
            // ok: csharp-weak-password-hash
            return SHA256.HashData(Encoding.UTF8.GetBytes(resetToken));
        }
    }
}

// ---- Adversarial cases ----
public class Adv5WeakPasswordHashController : Controller
{
  private readonly HttpClient _client; private readonly HttpClient http; private readonly IHttpClientFactory _factory;
  private readonly SqlConnection _conn; private readonly AppDb _db; private readonly IConfiguration _cfg;
  private static readonly string[] Allowed = { "name", "date" };
  private static readonly HashSet<string> Blocked = new() { "x" };
  void Adv5Hash1(string password) {
    // ruleid: csharp-weak-password-hash
    var h = MD5.Create().ComputeHash(Encoding.UTF8.GetBytes(password)); }
  void Adv5Hash2(string password) {
    // ruleid: csharp-weak-password-hash
    var h = SHA1.HashData(Encoding.UTF8.GetBytes(password)); }
  void Adv5Hash3(string password) {
    // ruleid: csharp-weak-password-hash
    using var sha = SHA256.Create(); var pwdHash = sha.ComputeHash(Encoding.UTF8.GetBytes(password)); }
  void Adv5Hash4(string password, byte[] salt) {
    // ok: csharp-weak-password-hash
    var h = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32); }
  void Adv5Hash5(byte[] fileBytes) {
    // ok: csharp-weak-password-hash
    var checksum = MD5.HashData(fileBytes); }
}

// ---- Adversarial cases: fully qualified encoding ----
public class Adv5WeakPasswordHashQualified
{
  private static string Adv5HashQualified(string password) {
    var md5 = MD5.Create();
    // ruleid: csharp-weak-password-hash
    var hash = md5.ComputeHash(System.Text.Encoding.ASCII.GetBytes(password));
    return BitConverter.ToString(hash); }
  private static string Adv5HashOfDocument(byte[] document) {
    var sha = SHA256.Create();
    // ok: csharp-weak-password-hash
    var hash = sha.ComputeHash(document);
    return BitConverter.ToString(hash); }
}
