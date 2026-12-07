// Annotated test file for java-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
package com.example.crypto;

import java.security.SecureRandom;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

public class TokenSealer {
    private static final SecureRandom RNG = new SecureRandom();
    private static final GCMParameterSpec SPEC = new GCMParameterSpec(128, randomNonce());
    private static final byte[] NONCE = randomNonce();
    private static final byte[] ZERO_NONCE = new byte[12];
    private static final byte[] STARTUP_NONCE = new byte[12];

    static {
        RNG.nextBytes(STARTUP_NONCE);
    }
    private static final AlgorithmParameterSpec PARAMS = new GCMParameterSpec(128, randomNonce());
    private static byte[] counterNonce = new byte[12];

    private static byte[] randomNonce() {
        byte[] n = new byte[12];
        RNG.nextBytes(n);
        return n;
    }

    public byte[] sealWithSpecField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, SPEC);
        return cipher.doFinal(data);
    }

    public byte[] sealWithQualifiedField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, TokenSealer.SPEC);
        return cipher.doFinal(data);
    }

    public byte[] sealWithParams(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, PARAMS);
        return cipher.doFinal(data);
    }

    public byte[] sealWithNonceField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-crypto-gcm-nonce-reuse
        GCMParameterSpec spec = new GCMParameterSpec(128, NONCE);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        return cipher.doFinal(data);
    }

    public byte[] sealWithZeroField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // Reported by java-crypto-static-iv (all-zero constant array), not by this rule.
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, ZERO_NONCE));
        return cipher.doFinal(data);
    }

    public byte[] sealWithStartupNonce(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ruleid: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, STARTUP_NONCE));
        return cipher.doFinal(data);
    }

    // --- safe shapes ---

    public byte[] openWithSpecField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.DECRYPT_MODE, key, SPEC);
        return cipher.doFinal(data);
    }

    public byte[] sealFresh(SecretKey key, byte[] data) throws Exception {
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        return cipher.doFinal(data);
    }

    public byte[] sealLocalSpec(SecretKey key, byte[] data) throws Exception {
        GCMParameterSpec SPEC = new GCMParameterSpec(128, randomNonce());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, SPEC);
        return cipher.doFinal(data);
    }

    public byte[] sealRefreshedField(SecretKey key, byte[] data) throws Exception {
        RNG.nextBytes(counterNonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, counterNonce));
        return cipher.doFinal(data);
    }

    public byte[] sealCounter(SecretKey key, byte[] data) throws Exception {
        increment(counterNonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, counterNonce));
        return cipher.doFinal(data);
    }

    public byte[] openWithNonceField(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, NONCE));
        return cipher.doFinal(data);
    }

    private static void increment(byte[] n) {
        n[11]++;
    }
}

class InstanceSealer {
    private final GCMParameterSpec spec;

    InstanceSealer(byte[] nonce) {
        this.spec = new GCMParameterSpec(128, nonce);
    }

    byte[] seal(SecretKey key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        // An instance field may be built per message: not reported (no proof of reuse).
        // ok: java-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, spec);
        return cipher.doFinal(data);
    }
}
