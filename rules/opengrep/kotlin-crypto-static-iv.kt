// Annotated test file for kotlin-crypto-static-iv. Deliberately vulnerable: do not run.
package com.example.crypto

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.IvParameterSpec

private val TOP_IV = "fedcba9876543210".toByteArray()

class Ivs(private val key: SecretKey) {
    companion object {
        private val IV = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8)
        private const val GCM_TAG = 128
        private val RNG = SecureRandom()
    }

    private val legacyIv = "0123456789abcdef".toByteArray(Charsets.UTF_8)
    private val scratch = ByteArray(16)

    fun constants() {
        // ruleid: kotlin-crypto-static-iv
        val a = IvParameterSpec(ByteArray(16))
        // ruleid: kotlin-crypto-static-iv
        val b = IvParameterSpec("0123456789abcdef".toByteArray(Charsets.UTF_8))
        // ruleid: kotlin-crypto-static-iv
        val c = IvParameterSpec(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 1, 2, 3, 4, 5, 6, 7, 8))
        // ruleid: kotlin-crypto-static-iv
        val d = IvParameterSpec(IV)
        // ruleid: kotlin-crypto-static-iv
        val e = GCMParameterSpec(GCM_TAG, ByteArray(12))
        // ruleid: kotlin-crypto-static-iv
        val f = IvParameterSpec(legacyIv)
        // ruleid: kotlin-crypto-static-iv
        val g = GCMParameterSpec(128, ByteArray(12) { 0 })
    }

    fun encrypt(data: ByteArray): ByteArray = Cipher.getInstance("AES/CBC/PKCS5Padding").apply {
        // ruleid: kotlin-crypto-static-iv
        init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(IV))
    }.doFinal(data)

    fun localZero(): GCMParameterSpec {
        val nonce = ByteArray(12)
        // ruleid: kotlin-crypto-static-iv
        return GCMParameterSpec(128, nonce)
    }

    fun localLiteral(): IvParameterSpec {
        val iv = "abcdefghijklmnop".encodeToByteArray()
        // ruleid: kotlin-crypto-static-iv
        return IvParameterSpec(iv)
    }

    // --- negatives ---

    fun random(): IvParameterSpec {
        val iv = ByteArray(16)
        RNG.nextBytes(iv)
        // ok: kotlin-crypto-static-iv
        return IvParameterSpec(iv)
    }

    // ok: kotlin-crypto-static-iv
    fun randomAlso(): GCMParameterSpec = GCMParameterSpec(128, ByteArray(12).also { RNG.nextBytes(it) })

    fun randomApply(): IvParameterSpec {
        val iv = ByteArray(16).apply { RNG.nextBytes(this) }
        // ok: kotlin-crypto-static-iv
        return IvParameterSpec(iv)
    }

    fun fromMessage(message: ByteArray): GCMParameterSpec {
        val iv = ByteArray(12)
        System.arraycopy(message, 0, iv, 0, 12)
        // ok: kotlin-crypto-static-iv
        return GCMParameterSpec(128, iv)
    }

    fun fromCopyInto(message: ByteArray): GCMParameterSpec {
        val iv = ByteArray(12)
        message.copyInto(iv, 0, 0, 12)
        // ok: kotlin-crypto-static-iv
        return GCMParameterSpec(128, iv)
    }

    fun fromBuffer(buf: ByteBuffer): GCMParameterSpec {
        val iv = ByteArray(12)
        buf.get(iv)
        // ok: kotlin-crypto-static-iv
        return GCMParameterSpec(128, iv)
    }

    // ok: kotlin-crypto-static-iv
    fun fromSlice(message: ByteArray): GCMParameterSpec = GCMParameterSpec(128, message.copyOfRange(0, 12))

    // ok: kotlin-crypto-static-iv
    fun parameter(iv: ByteArray) = IvParameterSpec(iv)

    fun decrypt(cipher: Cipher, data: ByteArray): IvParameterSpec {
        // ok: kotlin-crypto-static-iv
        return IvParameterSpec(cipher.iv)
    }

    fun scratchProperty(): IvParameterSpec {
        RNG.nextBytes(scratch)
        // ok: kotlin-crypto-static-iv
        return IvParameterSpec(scratch)
    }
}

fun topLevel(): IvParameterSpec {
    // ruleid: kotlin-crypto-static-iv
    return IvParameterSpec(TOP_IV)
}

private val ZERO_IV = ByteArray(12)

fun zeroProperty(): GCMParameterSpec {
    // A property created with ByteArray(n) may be filled elsewhere (see scratchProperty), so it is not reported.
    // todoruleid: kotlin-crypto-static-iv
    return GCMParameterSpec(128, ZERO_IV)
}

// --- Adversarial cases ---
object Round5Iv {
    fun zeroArray(key: SecretKey): Cipher {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        // ruleid: kotlin-crypto-static-iv
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(ByteArray(16)))
        return cipher
    }

    fun fresh(key: SecretKey): Cipher {
        val iv = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-static-iv
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher
    }

    fun decrypt(key: SecretKey, message: ByteArray): ByteArray {
        val iv = message.copyOfRange(0, 12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-static-iv
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
        return cipher.doFinal(message, 12, message.size - 12)
    }

    fun fromParameter(key: SecretKey, iv: ByteArray): Cipher {
        val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
        // ok: kotlin-crypto-static-iv
        cipher.init(Cipher.ENCRYPT_MODE, key, IvParameterSpec(iv))
        return cipher
    }
}
