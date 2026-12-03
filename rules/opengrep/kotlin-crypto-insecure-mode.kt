// Annotated test file for kotlin-crypto-insecure-mode. Deliberately vulnerable: do not run.
package com.example.crypto

import javax.crypto.Cipher

fun modes() {
    // ruleid: kotlin-crypto-insecure-mode
    val a = Cipher.getInstance("AES")
    // ruleid: kotlin-crypto-insecure-mode
    val b = Cipher.getInstance("AES/ECB/PKCS5Padding")
    // ruleid: kotlin-crypto-insecure-mode
    val c = Cipher.getInstance("RSA/ECB/NoPadding")
    // ok: kotlin-crypto-insecure-mode
    val d = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: kotlin-crypto-insecure-mode
    val e = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    // ok: kotlin-crypto-insecure-mode
    val f = Cipher.getInstance("AES/CBC/PKCS5Padding")
}

// --- Adversarial cases ---
object Round5Modes {
    private const val TRANSFORMATION = "AES/ECB/PKCS5Padding"

    fun constantName(): Cipher {
        // ruleid: kotlin-crypto-insecure-mode
        return Cipher.getInstance(TRANSFORMATION)
    }

    fun withProvider(): Cipher {
        // ruleid: kotlin-crypto-insecure-mode
        return Cipher.getInstance("AES/ECB/PKCS7Padding", "BC")
    }

    fun rsaOaep(): Cipher {
        // ok: kotlin-crypto-insecure-mode
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    }

    fun cbc(): Cipher {
        // ok: kotlin-crypto-insecure-mode
        return Cipher.getInstance("AES/CBC/PKCS5Padding")
    }

    fun keyWrap(): Cipher {
        // ok: kotlin-crypto-insecure-mode
        return Cipher.getInstance("AESWrap")
    }
}
