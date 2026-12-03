// Annotated test file for kotlin-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
package com.example.crypto

import javax.crypto.spec.GCMParameterSpec

const val TAG_BITS = 128

fun tags(nonce: ByteArray, buf: ByteArray, tagLen: Int) {
    // ruleid: kotlin-crypto-gcm-short-tag
    val a = GCMParameterSpec(64, nonce)
    // ruleid: kotlin-crypto-gcm-short-tag
    val b = GCMParameterSpec(96, buf, 0, 12)
    // ok: kotlin-crypto-gcm-short-tag
    val c = GCMParameterSpec(128, nonce)
    // ok: kotlin-crypto-gcm-short-tag
    val d = GCMParameterSpec(TAG_BITS, nonce)
    // ok: kotlin-crypto-gcm-short-tag
    val e = GCMParameterSpec(tagLen, nonce)
}

// --- Adversarial cases ---
object Round5Gcm {
    private const val TAG_BITS = 128
    private const val SHORT_TAG_BITS = 64

    fun constantShort(iv: ByteArray): GCMParameterSpec {
        // ruleid: kotlin-crypto-gcm-short-tag
        return GCMParameterSpec(SHORT_TAG_BITS, iv)
    }

    fun constantFull(iv: ByteArray): GCMParameterSpec {
        // ok: kotlin-crypto-gcm-short-tag
        return GCMParameterSpec(TAG_BITS, iv)
    }

    fun computed(iv: ByteArray): GCMParameterSpec {
        // ok: kotlin-crypto-gcm-short-tag
        return GCMParameterSpec(16 * 8, iv)
    }
}
