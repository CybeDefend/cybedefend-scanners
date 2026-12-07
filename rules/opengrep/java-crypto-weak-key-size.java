// Annotated test file for java-crypto-weak-key-size. Deliberately vulnerable: do not run.
package com.example.crypto;

import java.security.KeyPairGenerator;
import java.security.spec.RSAKeyGenParameterSpec;
import javax.crypto.KeyGenerator;

public class Keys {
    public void weak() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        // ruleid: java-crypto-weak-key-size
        rsa.initialize(1024);
        KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA");
        // ruleid: java-crypto-weak-key-size
        dsa.initialize(512, new java.security.SecureRandom());
        // ruleid: java-crypto-weak-key-size
        RSAKeyGenParameterSpec spec = new RSAKeyGenParameterSpec(768, RSAKeyGenParameterSpec.F4);
        KeyGenerator bf = KeyGenerator.getInstance("Blowfish");
        // ruleid: java-crypto-weak-key-size
        bf.init(64);
    }

    public void strong(int configuredBits) throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        // ok: java-crypto-weak-key-size
        rsa.initialize(3072);
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
        // ok: java-crypto-weak-key-size
        ec.initialize(256);
        KeyGenerator aes = KeyGenerator.getInstance("AES");
        // ok: java-crypto-weak-key-size
        aes.init(128);
        KeyPairGenerator other = KeyPairGenerator.getInstance("RSA");
        // ok: java-crypto-weak-key-size
        other.initialize(configuredBits);
    }
}

// Fully qualified names.
class FullyQualified_java_crypto_weak_key_size {
    void sizes() throws Exception {
        java.security.KeyPairGenerator weak = java.security.KeyPairGenerator.getInstance("RSA");
        // ruleid: java-crypto-weak-key-size
        weak.initialize(1024);
        java.security.KeyPairGenerator strong = java.security.KeyPairGenerator.getInstance("RSA");
        // ok: java-crypto-weak-key-size
        strong.initialize(3072);
        java.security.KeyPairGenerator ec = java.security.KeyPairGenerator.getInstance("EC");
        // ok: java-crypto-weak-key-size
        ec.initialize(256);
    }
}
