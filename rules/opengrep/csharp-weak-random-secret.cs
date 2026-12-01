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
