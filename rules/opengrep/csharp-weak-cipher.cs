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
