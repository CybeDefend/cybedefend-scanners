// Annotated test file for java-crypto-pbkdf2-low-iteration-count. Deliberately vulnerable: do not run.
package com.example.kdf;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

public class Kdf {
    private static final int WEAK_ITERATIONS = 1000;
    private static final int ITERATIONS = 600_000;

    public byte[] weak(char[] pw, byte[] salt) throws Exception {
        // ruleid: java-crypto-pbkdf2-low-iteration-count
        PBEKeySpec spec = new PBEKeySpec(pw, salt, 1000, 256);
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
    }

    public byte[] tutorial(char[] pw, byte[] salt) throws Exception {
        // ruleid: java-crypto-pbkdf2-low-iteration-count
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1").generateSecret(new PBEKeySpec(pw, salt, 65536, 128)).getEncoded();
    }

    public PBEKeySpec constant(char[] pw, byte[] salt) {
        // ruleid: java-crypto-pbkdf2-low-iteration-count
        return new PBEKeySpec(pw, salt, WEAK_ITERATIONS, 256);
    }

    public PBEParameterSpec legacy(byte[] salt) {
        // ruleid: java-crypto-pbkdf2-low-iteration-count
        return new PBEParameterSpec(salt, 20);
    }

    public PBEKeySpec strong(char[] pw, byte[] salt) {
        // ok: java-crypto-pbkdf2-low-iteration-count
        return new PBEKeySpec(pw, salt, 600000, 256);
    }

    public PBEKeySpec strongConstant(char[] pw, byte[] salt) {
        // ok: java-crypto-pbkdf2-low-iteration-count
        return new PBEKeySpec(pw, salt, ITERATIONS, 256);
    }

    public PBEKeySpec configured(char[] pw, byte[] salt, int iterations) {
        // ok: java-crypto-pbkdf2-low-iteration-count
        return new PBEKeySpec(pw, salt, iterations, 256);
    }

    public PBEKeySpec passwordOnly(char[] pw) {
        // ok: java-crypto-pbkdf2-low-iteration-count
        return new PBEKeySpec(pw);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_crypto_pbkdf2_low_iteration_count {

    void specs(char[] password, byte[] salt) {
        // ruleid: java-crypto-pbkdf2-low-iteration-count
        javax.crypto.spec.PBEKeySpec weak = new javax.crypto.spec.PBEKeySpec(password, salt, 1000, 256);
        // ok: java-crypto-pbkdf2-low-iteration-count
        javax.crypto.spec.PBEKeySpec strong = new javax.crypto.spec.PBEKeySpec(password, salt, 600000, 256);
    }
}
