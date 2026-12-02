// Annotated test file for kotlin-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
package com.example.crypto

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

object TokenSealer {
    private val RNG = SecureRandom()
    private val SPEC = GCMParameterSpec(128, ByteArray(12).also { RNG.nextBytes(it) })
    private val NONCE = ByteArray(12).also { RNG.nextBytes(it) }
    private val ZERO_NONCE = ByteArray(12)
    private val LITERAL_NONCE = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
    private var counter = ByteArray(12)

    fun sealSpec(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ruleid: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, SPEC)
        return cipher.doFinal(data)
    }

    fun sealApply(key: SecretKey, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").apply {
            // ruleid: kotlin-crypto-gcm-nonce-reuse
            init(Cipher.ENCRYPT_MODE, key, SPEC)
        }.doFinal(data)

    fun sealNonce(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ruleid: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, NONCE))
        return cipher.doFinal(data)
    }

    fun sealZero(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ruleid: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, ZERO_NONCE))
        return cipher.doFinal(data)
    }

    // --- safe shapes ---

    fun sealLiteral(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // Reported by kotlin-crypto-static-iv (literal array), not by this rule.
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, LITERAL_NONCE))
        return cipher.doFinal(data)
    }

    fun openSpec(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.DECRYPT_MODE, key, SPEC)
        return cipher.doFinal(data)
    }

    fun sealFresh(key: SecretKey, data: ByteArray): ByteArray {
        val nonce = ByteArray(12).also { RNG.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, nonce))
        return cipher.doFinal(data)
    }

    fun sealShadow(key: SecretKey, data: ByteArray): ByteArray {
        val SPEC = GCMParameterSpec(128, ByteArray(12).also { RNG.nextBytes(it) })
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, SPEC)
        return cipher.doFinal(data)
    }

    fun sealRefreshed(key: SecretKey, data: ByteArray): ByteArray {
        RNG.nextBytes(NONCE)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, NONCE))
        return cipher.doFinal(data)
    }
}

object CounterSealer {
    private val COUNTER = ByteArray(12)

    fun seal(key: SecretKey, data: ByteArray): ByteArray {
        increment(COUNTER)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, COUNTER))
        return cipher.doFinal(data)
    }

    fun sealSpecVar(key: SecretKey, data: ByteArray): ByteArray {
        increment(COUNTER)
        val spec = GCMParameterSpec(128, COUNTER)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)
        return cipher.doFinal(data)
    }

    private fun increment(n: ByteArray) {
        n[11]++
    }
}

class Sealer(private val spec: GCMParameterSpec) {
    fun seal(key: SecretKey, data: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        // An instance property may be built per message: not reported.
        // ok: kotlin-crypto-gcm-nonce-reuse
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)
        return cipher.doFinal(data)
    }

    companion object {
        private val SHARED = GCMParameterSpec(128, ByteArray(12))

        fun sealShared(key: SecretKey, data: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            // ruleid: kotlin-crypto-gcm-nonce-reuse
            cipher.init(Cipher.ENCRYPT_MODE, key, SHARED)
            return cipher.doFinal(data)
        }
    }
}
