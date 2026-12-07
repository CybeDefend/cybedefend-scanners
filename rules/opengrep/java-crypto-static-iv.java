// Annotated test file for java-crypto-static-iv. Deliberately vulnerable: do not run.
package com.example.crypto;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;

public class Ivs {
    private static final byte[] IV = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    private static final SecureRandom RNG = new SecureRandom();

    public void constants() {
        // ruleid: java-crypto-static-iv
        IvParameterSpec a = new IvParameterSpec(new byte[16]);
        // ruleid: java-crypto-static-iv
        IvParameterSpec b = new IvParameterSpec("0123456789abcdef".getBytes(StandardCharsets.UTF_8));
        // ruleid: java-crypto-static-iv
        IvParameterSpec c = new IvParameterSpec(new byte[] {1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8});
        // ruleid: java-crypto-static-iv
        IvParameterSpec d = new IvParameterSpec(IV);
        // ruleid: java-crypto-static-iv
        GCMParameterSpec e = new GCMParameterSpec(128, new byte[12]);
    }

    public void localZero() {
        byte[] nonce = new byte[12];
        // ruleid: java-crypto-static-iv
        GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
    }

    public void random() {
        byte[] iv = new byte[16];
        RNG.nextBytes(iv);
        // ok: java-crypto-static-iv
        IvParameterSpec spec = new IvParameterSpec(iv);
    }

    public void fromMessage(byte[] message) {
        byte[] iv = new byte[12];
        System.arraycopy(message, 0, iv, 0, 12);
        // ok: java-crypto-static-iv
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
    }

    public void fromBuffer(ByteBuffer buf) {
        byte[] iv = new byte[12];
        buf.get(iv);
        // ok: java-crypto-static-iv
        GCMParameterSpec spec = new GCMParameterSpec(128, iv);
    }

    public void parameter(byte[] iv) {
        // ok: java-crypto-static-iv
        IvParameterSpec spec = new IvParameterSpec(iv);
    }
}

// Fully qualified names.
class FullyQualified_java_crypto_static_iv {
    void ivs(byte[] random) throws Exception {
        // ruleid: java-crypto-static-iv
        javax.crypto.spec.IvParameterSpec a = new javax.crypto.spec.IvParameterSpec("0123456789abcdef".getBytes());
        // ruleid: java-crypto-static-iv
        javax.crypto.spec.GCMParameterSpec b = new javax.crypto.spec.GCMParameterSpec(128, new byte[12]);
        byte[] fresh = new byte[12];
        new java.security.SecureRandom().nextBytes(fresh);
        // ok: java-crypto-static-iv
        javax.crypto.spec.GCMParameterSpec c = new javax.crypto.spec.GCMParameterSpec(128, fresh);
        // ok: java-crypto-static-iv
        javax.crypto.spec.IvParameterSpec d = new javax.crypto.spec.IvParameterSpec(random);
    }
}
