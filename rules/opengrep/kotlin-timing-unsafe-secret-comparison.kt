// Annotated test file for kotlin-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
package com.example.webhooks

import io.ktor.server.application.ApplicationCall
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class Webhooks(private val apiKey: String, private val signingSecret: ByteArray) {

    fun github(call: ApplicationCall, body: ByteArray): Boolean {
        val signature = call.request.headers["X-Hub-Signature-256"]
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(signingSecret, "HmacSHA256"))
        val expected = "sha256=" + mac.doFinal(body).joinToString("") { "%02x".format(it) }
        // ruleid: kotlin-timing-unsafe-secret-comparison
        return signature == expected
    }

    fun raw(mac: Mac, body: ByteArray, provided: ByteArray): Boolean {
        // ruleid: kotlin-timing-unsafe-secret-comparison
        return mac.doFinal(body).contentEquals(provided)
    }

    fun key(call: ApplicationCall): Boolean {
        // ruleid: kotlin-timing-unsafe-secret-comparison
        return call.request.headers["X-Api-Key"] != apiKey
    }

    fun reset(user: User, token: String): Boolean {
        // ruleid: kotlin-timing-unsafe-secret-comparison
        return user.resetToken == token
    }

    fun computed(computedSignature: String, header: String): Boolean {
        // ruleid: kotlin-timing-unsafe-secret-comparison
        return computedSignature.equals(header)
    }

    // --- safe shapes ---

    fun safe(mac: Mac, body: ByteArray, header: String): Boolean {
        // ok: kotlin-timing-unsafe-secret-comparison
        return MessageDigest.isEqual(mac.doFinal(body), header.toByteArray())
    }

    fun metadata(token: String?, tokenType: String, signature: String): Boolean {
        // ok: kotlin-timing-unsafe-secret-comparison
        if (token == null) return false
        // ok: kotlin-timing-unsafe-secret-comparison
        if (tokenType == "Bearer") return true
        // ok: kotlin-timing-unsafe-secret-comparison
        return signature.length == 64
    }

    fun checksum(digest: ByteArray, expectedDigest: ByteArray): Boolean {
        // ok: kotlin-timing-unsafe-secret-comparison
        return digest.contentEquals(expectedDigest)
    }

    fun refresh(previousToken: String, accessToken: String) {
        // ok: kotlin-timing-unsafe-secret-comparison
        if (accessToken != previousToken) save(accessToken)
    }

    override fun equals(other: Any?): Boolean {
        // ok: kotlin-timing-unsafe-secret-comparison
        return other is Webhooks && apiKey == other.apiKey
    }
}
