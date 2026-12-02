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
