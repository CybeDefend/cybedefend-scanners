// Annotated test file for java-crypto-weak-cipher. Deliberately vulnerable: do not run.
package com.example.crypto;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.NullCipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.DESKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class WeakCiphers {
    public void examples(byte[] key) throws Exception {
        // ruleid: java-crypto-weak-cipher
        Cipher des = Cipher.getInstance("DES/CBC/PKCS5Padding");
        // ruleid: java-crypto-weak-cipher
        Cipher tdes = Cipher.getInstance("DESede/CBC/PKCS5Padding");
        // ruleid: java-crypto-weak-cipher
        Cipher rc4 = Cipher.getInstance("RC4");
        // ruleid: java-crypto-weak-cipher
        Cipher bf = Cipher.getInstance("Blowfish/CBC/PKCS5Padding", "BC");
        // ruleid: java-crypto-weak-cipher
        KeyGenerator kg = KeyGenerator.getInstance("DES");
        // ruleid: java-crypto-weak-cipher
        SecretKeyFactory pbe = SecretKeyFactory.getInstance("PBEWithMD5AndDES");
        // ruleid: java-crypto-weak-cipher
        SecretKeySpec spec = new SecretKeySpec(key, "RC2");
        // ruleid: java-crypto-weak-cipher
        DESKeySpec dks = new DESKeySpec(key);
        // ruleid: java-crypto-weak-cipher
        Cipher none = new NullCipher();

        // ok: java-crypto-weak-cipher
        Cipher gcm = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-weak-cipher
        Cipher chacha = Cipher.getInstance("ChaCha20-Poly1305");
        // ok: java-crypto-weak-cipher
        SecretKeySpec aes = new SecretKeySpec(key, "AES");
        // ok: java-crypto-weak-cipher
        SecretKeyFactory pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        // ok: java-crypto-weak-cipher
        String label = "DES";
    }
}

// Fully qualified names, provider argument, look-alike receivers.
class FullyQualified_java_crypto_weak_cipher {
    void names(byte[] key) throws Exception {
        // ruleid: java-crypto-weak-cipher
        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("DES/CBC/PKCS5Padding", "SunJCE");
        // ruleid: java-crypto-weak-cipher
        javax.crypto.SecretKey k = javax.crypto.KeyGenerator.getInstance("DES").generateKey();
        // ruleid: java-crypto-weak-cipher
        javax.crypto.Cipher p = javax.crypto.Cipher.getInstance("DESede/ECB/PKCS5Padding", java.security.Security.getProvider("SunJCE"));
        // ruleid: java-crypto-weak-cipher
        java.security.Key spec = new javax.crypto.spec.SecretKeySpec(key, "Blowfish");
        // ok: java-crypto-weak-cipher
        javax.crypto.Cipher g = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        // ok: java-crypto-weak-cipher
        javax.crypto.SecretKey a = javax.crypto.KeyGenerator.getInstance("AES").generateKey();
        // ok: java-crypto-weak-cipher
        java.security.MessageDigest md = java.security.MessageDigest.getInstance("DES");
        // ok: java-crypto-weak-cipher
        Object other = CodecRegistry.getInstance("DES");
    }
}
