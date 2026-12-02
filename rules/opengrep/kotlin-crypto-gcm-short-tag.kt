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
