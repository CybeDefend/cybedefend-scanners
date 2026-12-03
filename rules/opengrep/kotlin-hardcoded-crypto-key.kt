// Annotated test file for kotlin-hardcoded-crypto-key. Deliberately vulnerable: do not run.
package com.example.crypto

import android.util.Base64
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

private const val AES_KEY = "0123456789abcdef"

class TokenCipher(private val configuredKey: String) {
    companion object {
        private const val MAC_SECRET = "mac-secret-value"
    }

    fun literal(): Cipher {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        // ruleid: kotlin-hardcoded-crypto-key
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec("s3cr3t-k3y-12345".toByteArray(Charsets.UTF_8), "AES"))
        return c
    }

    fun constant(): SecretKeySpec {
        // ruleid: kotlin-hardcoded-crypto-key
        return SecretKeySpec(AES_KEY.toByteArray(), "AES")
    }

    fun mac(): Mac {
        val mac = Mac.getInstance("HmacSHA256")
        // A fixed HMAC key is often a domain-separation label, not a secret: not reported.
        // ok: kotlin-hardcoded-crypto-key
        mac.init(SecretKeySpec(MAC_SECRET.toByteArray(), "HmacSHA256"))
        // ruleid: kotlin-hardcoded-crypto-key
        val k = SecretKeySpec(MAC_SECRET.toByteArray(), "AES")
        return mac
    }

    fun bytes(): SecretKeySpec {
        // ruleid: kotlin-hardcoded-crypto-key
        return SecretKeySpec(byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16), "AES")
    }

    fun base64(): SecretKeySpec {
        // ruleid: kotlin-hardcoded-crypto-key
        return SecretKeySpec(Base64.decode("q83vEjRWeJCrze8SNFZ4kA==", Base64.DEFAULT), "AES")
    }

    fun zeros(): SecretKeySpec {
        // ruleid: kotlin-hardcoded-crypto-key
        return SecretKeySpec(ByteArray(16), "AES")
    }

    fun generated(): SecretKey {
        val kg = KeyGenerator.getInstance("AES")
        kg.init(256, SecureRandom())
        // ok: kotlin-hardcoded-crypto-key
        return kg.generateKey()
    }

    fun fromConfig(): SecretKeySpec {
        // ok: kotlin-hardcoded-crypto-key
        return SecretKeySpec(Base64.decode(configuredKey, Base64.DEFAULT), "AES")
    }

    fun random(): SecretKeySpec {
        val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
        // ok: kotlin-hardcoded-crypto-key
        return SecretKeySpec(key, "AES")
    }
}

// --- Adversarial cases ---
object Round5CryptoKeys {
    fun fromKeyStore(alias: String): SecretKey {
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        // ok: kotlin-hardcoded-crypto-key
        return keyStore.getKey(alias, null) as SecretKey
    }

    fun fromEnvironment(): SecretKeySpec =
        // ok: kotlin-hardcoded-crypto-key
        SecretKeySpec(Base64.getDecoder().decode(System.getenv("DATA_KEY")), "AES")

    fun derived(password: CharArray, salt: ByteArray): SecretKeySpec {
        val bytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(password, salt, 310_000, 256)).encoded
        // ok: kotlin-hardcoded-crypto-key
        return SecretKeySpec(bytes, "AES")
    }

    fun literal(): SecretKeySpec =
        // ruleid: kotlin-hardcoded-crypto-key
        SecretKeySpec("0123456789abcdef".toByteArray(), "AES")

    fun zeroKey(): SecretKeySpec =
        // ruleid: kotlin-hardcoded-crypto-key
        SecretKeySpec(ByteArray(32), "AES")
}
