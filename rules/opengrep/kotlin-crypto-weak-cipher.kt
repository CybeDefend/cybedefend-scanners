// Annotated test file for kotlin-crypto-weak-cipher. Deliberately vulnerable: do not run.
package com.example.crypto

import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.NullCipher
import javax.crypto.spec.SecretKeySpec

fun ciphers(key: ByteArray) {
    // ruleid: kotlin-crypto-weak-cipher
    val des = Cipher.getInstance("DES/CBC/PKCS5Padding")
    // ruleid: kotlin-crypto-weak-cipher
    val rc4 = Cipher.getInstance("RC4")
    // ruleid: kotlin-crypto-weak-cipher
    val tdes = KeyGenerator.getInstance("DESede")
    // ruleid: kotlin-crypto-weak-cipher
    val bf = SecretKeySpec(key, "Blowfish")
    // ruleid: kotlin-crypto-weak-cipher
    val none = NullCipher()
    // ok: kotlin-crypto-weak-cipher
    val gcm = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: kotlin-crypto-weak-cipher
    val aes = SecretKeySpec(key, "AES")
    // ok: kotlin-crypto-weak-cipher
    val label = "DES"
}

// --- Adversarial cases ---
object Round5Ciphers {
    private const val LEGACY = "DES/CBC/PKCS5Padding"

    fun constantName(key: SecretKey): Cipher {
        // ruleid: kotlin-crypto-weak-cipher
        return Cipher.getInstance(LEGACY)
    }

    fun fullyQualified(): Cipher {
        // ruleid: kotlin-crypto-weak-cipher
        return javax.crypto.Cipher.getInstance("RC4")
    }

    fun tripleDesWithMode(): Cipher {
        // ruleid: kotlin-crypto-weak-cipher
        return Cipher.getInstance("DESede/ECB/PKCS5Padding")
    }

    fun modern(): Cipher {
        // ok: kotlin-crypto-weak-cipher
        return Cipher.getInstance("AES/GCM/NoPadding")
    }

    fun chacha(): Cipher {
        // ok: kotlin-crypto-weak-cipher
        return Cipher.getInstance("ChaCha20-Poly1305")
    }

    fun nameInText(): String {
        // ok: kotlin-crypto-weak-cipher
        return "DES is not accepted by this service"
    }
}
