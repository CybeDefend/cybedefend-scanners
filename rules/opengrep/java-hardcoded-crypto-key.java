// Annotated test file for java-hardcoded-crypto-key. Deliberately vulnerable: do not run.
package com.example.crypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.DESKeySpec;
import javax.crypto.spec.DESedeKeySpec;
import javax.crypto.spec.SecretKeySpec;

public class TokenCipher {
    private static final String AES_KEY = "0123456789abcdef";
    private static final byte[] MAC_KEY = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    private static final byte[] DES_KEY = "sdf@!#verf-wv6Fwe".getBytes(StandardCharsets.UTF_8);
    private final String configuredKey;

    public TokenCipher(String configuredKey) { this.configuredKey = configuredKey; }

    public Cipher literal() throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-hardcoded-crypto-key
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec("s3cr3t-k3y-12345".getBytes(StandardCharsets.UTF_8), "AES"));
        return c;
    }

    public SecretKeySpec constant() {
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(AES_KEY.getBytes(), "AES");
    }

    public Mac mac() throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        // A fixed HMAC key is often a domain-separation label, not a secret: not reported.
        // ok: java-hardcoded-crypto-key
        mac.init(new SecretKeySpec(MAC_KEY, "HmacSHA256"));
        return mac;
    }

    public SecretKeySpec constantBytes() {
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(MAC_KEY, "AES");
    }

    public SecretKeySpec base64() {
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(Base64.getDecoder().decode("q83vEjRWeJA="), "DES");
    }

    public SecretKeySpec zeros() {
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(new byte[16], "AES");
    }

    public SecretKeySpec inlineArray() {
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(new byte[] {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}, "DES");
    }

    public Object desKeys() throws Exception {
        // ruleid: java-hardcoded-crypto-key
        Object a = new DESKeySpec(DES_KEY);
        // ruleid: java-hardcoded-crypto-key
        Object b = new DESedeKeySpec("0123456789abcdef01234567".getBytes(StandardCharsets.UTF_8));
        // ruleid: java-hardcoded-crypto-key
        return new SecretKeySpec(DES_KEY, "DES");
    }

    public SecretKey generated() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256, new SecureRandom());
        // ok: java-hardcoded-crypto-key
        return kg.generateKey();
    }

    public SecretKeySpec fromConfig() {
        // ok: java-hardcoded-crypto-key
        return new SecretKeySpec(Base64.getDecoder().decode(configuredKey), "AES");
    }

    public SecretKeySpec fromEnv() {
        // ok: java-hardcoded-crypto-key
        return new SecretKeySpec(System.getenv("APP_KEY").getBytes(StandardCharsets.UTF_8), "HmacSHA256");
    }

    public SecretKeySpec randomBytes() {
        byte[] key = new byte[32];
        new SecureRandom().nextBytes(key);
        // ok: java-hardcoded-crypto-key
        return new SecretKeySpec(key, "AES");
    }
}

// Fully qualified names.
class FullyQualified_java_hardcoded_crypto_key {
    void keys(byte[] loaded) {
        // ruleid: java-hardcoded-crypto-key
        java.security.Key a = new javax.crypto.spec.SecretKeySpec("0123456789abcdef".getBytes(), "AES");
        // ruleid: java-hardcoded-crypto-key
        java.security.Key b = new javax.crypto.spec.SecretKeySpec(java.util.Base64.getDecoder().decode("c2VjcmV0LWtleS12YWx1ZQ=="), "AES");
        // ok: java-hardcoded-crypto-key
        java.security.Key c = new javax.crypto.spec.SecretKeySpec(loaded, "AES");
        // ok: java-hardcoded-crypto-key
        java.security.Key d = new javax.crypto.spec.SecretKeySpec("label".getBytes(), "HmacSHA256");
    }
}
