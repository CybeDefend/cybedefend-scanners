// Annotated test file for kotlin-insecure-random. Deliberately vulnerable: do not run.
package com.example.random

import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import java.util.concurrent.ThreadLocalRandom
import kotlin.random.Random
import kotlin.random.asKotlinRandom

class Tokens {
    private val random = Random(System.nanoTime())
    private val secure = SecureRandom()

    companion object {
        private const val CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    }

    fun assign() {
        // ruleid: kotlin-insecure-random
        val resetToken = Random.nextLong()
        // ruleid: kotlin-insecure-random
        val sessionId = java.lang.Long.toHexString(random.nextLong())
        // ruleid: kotlin-insecure-random
        val otp = 100000 + ThreadLocalRandom.current().nextInt(900000)
        val password: String
        // ruleid: kotlin-insecure-random
        password = "p" + Math.random()
        // ruleid: kotlin-insecure-random
        val salt: ByteArray = Random.Default.nextBytes(16)
        // ruleid: kotlin-insecure-random
        val apiKey = (1..32).map { CHARS.random() }.joinToString("")
        // ruleid: kotlin-insecure-random
        val csrfToken = "${java.util.Random().nextInt()}"
    }

    fun generateToken(): String {
        val sb = StringBuilder()
        repeat(32) {
            // ruleid: kotlin-insecure-random
            sb.append(CHARS[random.nextInt(CHARS.length)])
        }
        return sb.toString()
    }

    // ruleid: kotlin-insecure-random
    fun randomPassword(length: Int = 12) = (1..length).map { CHARS.random() }.joinToString("")

    fun newNonce(): Long {
        val rng = Random(42)
        // ruleid: kotlin-insecure-random
        return rng.nextLong()
    }

    // --- negatives ---

    fun generateSecureToken(): String {
        val b = ByteArray(32)
        // ok: kotlin-insecure-random
        secure.nextBytes(b)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b)
    }

    // ok: kotlin-insecure-random
    fun generateSecurePassword(length: Int) = (1..length).map { CHARS.random(secure.asKotlinRandom()) }.joinToString("")

    fun localSecureToken(): Int {
        val rng = SecureRandom()
        // ok: kotlin-insecure-random
        return rng.nextInt()
    }

    // ok: kotlin-insecure-random
    fun sessionToken(): String = UUID.randomUUID().toString()

    fun pickColor(): Int {
        // ok: kotlin-insecure-random
        val index = random.nextInt(10)
        return index
    }

    fun backoff(): Long {
        // ok: kotlin-insecure-random
        val jitter = ThreadLocalRandom.current().nextLong(100)
        return jitter
    }

    fun shuffleTokens(tokens: MutableList<String>) {
        // ok: kotlin-insecure-random
        tokens.shuffle(Random(42))
    }

    fun avatar(colors: List<String>): String {
        // ok: kotlin-insecure-random
        val color = colors.random()
        return color
    }

    fun tokenCount(): Int {
        // ok: kotlin-insecure-random
        val count = tokenLimit()
        return count
    }

    private fun tokenLimit() = 5
}

// --- Adversarial cases ---
class Round5Tokens {
    fun charsRandom(): String {
        val alphabet = ('a'..'z') + ('0'..'9')
        // ruleid: kotlin-insecure-random
        val resetToken = (1..32).map { alphabet.random() }.joinToString("")
        return resetToken
    }

    fun secure(): String {
        val bytes = ByteArray(32)
        // ok: kotlin-insecure-random
        SecureRandom().nextBytes(bytes)
        // ok: kotlin-insecure-random
        val sessionToken = Base64.getUrlEncoder().encodeToString(bytes)
        return sessionToken
    }

    fun secureInstanceName(): Int {
        val random = SecureRandom()
        // ok: kotlin-insecure-random
        val otp = random.nextInt(1_000_000)
        return otp
    }

    fun jitter(): Long {
        // ok: kotlin-insecure-random
        val retryDelayMillis = Random.nextLong(100, 500)
        return retryDelayMillis
    }

    fun uuid(): String {
        // ok: kotlin-insecure-random
        val csrfToken = UUID.randomUUID().toString()
        return csrfToken
    }
}
