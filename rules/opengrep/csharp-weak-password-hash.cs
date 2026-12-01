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
