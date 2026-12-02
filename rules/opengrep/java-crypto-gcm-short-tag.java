// Annotated test file for java-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
package com.example.crypto;

import javax.crypto.spec.GCMParameterSpec;

public class Tags {
    private static final int TAG_BITS = 128;

    public void tags(byte[] nonce, byte[] buf, int tagLen) {
        // ruleid: java-crypto-gcm-short-tag
        GCMParameterSpec a = new GCMParameterSpec(64, nonce);
        // ruleid: java-crypto-gcm-short-tag
        GCMParameterSpec b = new GCMParameterSpec(96, buf, 0, 12);
        // ruleid: java-crypto-gcm-short-tag
        GCMParameterSpec c = new GCMParameterSpec(32, nonce);
        // ok: java-crypto-gcm-short-tag
        GCMParameterSpec d = new GCMParameterSpec(128, nonce);
        // ok: java-crypto-gcm-short-tag
        GCMParameterSpec e = new GCMParameterSpec(TAG_BITS, nonce);
        // ok: java-crypto-gcm-short-tag
        GCMParameterSpec f = new GCMParameterSpec(tagLen, nonce);
        // ok: java-crypto-gcm-short-tag
        GCMParameterSpec g = new GCMParameterSpec(16 * 8, nonce);
    }
}
