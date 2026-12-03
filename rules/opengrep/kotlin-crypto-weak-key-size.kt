// Annotated test file for kotlin-crypto-weak-key-size. Deliberately vulnerable: do not run.
package com.example.crypto

import java.security.KeyPairGenerator
import java.security.spec.RSAKeyGenParameterSpec

fun keys(bits: Int) {
    val g = KeyPairGenerator.getInstance("RSA")
    // ruleid: kotlin-crypto-weak-key-size
    g.initialize(1024)
    val pair = KeyPairGenerator.getInstance("DSA").apply {
        // ruleid: kotlin-crypto-weak-key-size
        initialize(512)
    }.generateKeyPair()
    // ruleid: kotlin-crypto-weak-key-size
    val spec = RSAKeyGenParameterSpec(768, RSAKeyGenParameterSpec.F4)

    val ok = KeyPairGenerator.getInstance("RSA")
    // ok: kotlin-crypto-weak-key-size
    ok.initialize(4096)
    val ec = KeyPairGenerator.getInstance("EC")
    // ok: kotlin-crypto-weak-key-size
    ec.initialize(256)
    val cfg = KeyPairGenerator.getInstance("RSA")
    // ok: kotlin-crypto-weak-key-size
    cfg.initialize(bits)
}

// --- Adversarial cases ---
object Round5Keys {
    private const val LEGACY_BITS = 1024

    fun constantSize(): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        // ruleid: kotlin-crypto-weak-key-size
        generator.initialize(LEGACY_BITS)
        return generator.generateKeyPair()
    }

    fun strong(): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        // ok: kotlin-crypto-weak-key-size
        generator.initialize(3072)
        return generator.generateKeyPair()
    }

    fun ellipticCurve(): KeyPair {
        val generator = KeyPairGenerator.getInstance("EC")
        // ok: kotlin-crypto-weak-key-size
        generator.initialize(256)
        return generator.generateKeyPair()
    }

    fun configured(bits: Int): KeyPair {
        val generator = KeyPairGenerator.getInstance("RSA")
        // ok: kotlin-crypto-weak-key-size
        generator.initialize(bits)
        return generator.generateKeyPair()
    }
}
