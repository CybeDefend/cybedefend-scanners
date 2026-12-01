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
