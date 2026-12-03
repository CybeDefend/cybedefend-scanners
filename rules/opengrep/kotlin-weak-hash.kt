// Annotated test file for kotlin-weak-hash. Deliberately vulnerable: do not run.
package com.example.hash

import java.security.MessageDigest
import org.apache.commons.codec.digest.DigestUtils

class Hashes {
    fun md5(data: ByteArray): ByteArray {
        // ruleid: kotlin-weak-hash
        val md = MessageDigest.getInstance("MD5")
        return md.digest(data)
    }

    // ruleid: kotlin-weak-hash
    fun sha1(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-1").digest(data)

    // ruleid: kotlin-weak-hash
    fun codec(s: String): String = DigestUtils.md5Hex(s)

    // ok: kotlin-weak-hash
    fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

    // ok: kotlin-weak-hash
    fun codec256(s: String): String = DigestUtils.sha256Hex(s)

    // ok: kotlin-weak-hash
    fun label() = "MD5"
}

// --- Adversarial cases ---
object Round5Digests {
    private const val ALGORITHM = "MD5"

    fun constantName(data: ByteArray): ByteArray {
        // ruleid: kotlin-weak-hash
        return MessageDigest.getInstance(ALGORITHM).digest(data)
    }

    fun lowerCase(data: ByteArray): ByteArray {
        // ruleid: kotlin-weak-hash
        return MessageDigest.getInstance("sha1").digest(data)
    }

    fun withProvider(data: ByteArray): ByteArray {
        // ruleid: kotlin-weak-hash
        return MessageDigest.getInstance("SHA-1", "BC").digest(data)
    }

    fun sha256(data: ByteArray): ByteArray {
        // ok: kotlin-weak-hash
        return MessageDigest.getInstance("SHA-256").digest(data)
    }

    fun sha512t(data: ByteArray): ByteArray {
        // ok: kotlin-weak-hash
        return MessageDigest.getInstance("SHA-512/256").digest(data)
    }

    fun guavaSha256(data: ByteArray): HashCode {
        // ok: kotlin-weak-hash
        return Hashing.sha256().hashBytes(data)
    }

    fun unrelatedMd5Name(file: File): String {
        // ok: kotlin-weak-hash
        return file.md5Checksum
    }
}
