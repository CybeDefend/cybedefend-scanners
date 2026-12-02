// Annotated test file for kotlin-crypto-pbkdf2-low-iteration-count. Deliberately vulnerable: do not run.
package com.example.kdf

import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

const val ITERATIONS = 310_000

class Kdf {
    fun weak(pw: CharArray, salt: ByteArray): ByteArray {
        // ruleid: kotlin-crypto-pbkdf2-low-iteration-count
        val spec = PBEKeySpec(pw, salt, 10000, 256)
        return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
    }

    // ruleid: kotlin-crypto-pbkdf2-low-iteration-count
    fun tutorial(pw: CharArray, salt: ByteArray) = PBEKeySpec(pw, salt, 65536, 128)

    // ok: kotlin-crypto-pbkdf2-low-iteration-count
    fun strong(pw: CharArray, salt: ByteArray) = PBEKeySpec(pw, salt, 600000, 256)

    // ok: kotlin-crypto-pbkdf2-low-iteration-count
    fun configured(pw: CharArray, salt: ByteArray, n: Int) = PBEKeySpec(pw, salt, n, 256)

    // ok: kotlin-crypto-pbkdf2-low-iteration-count
    fun constant(pw: CharArray, salt: ByteArray) = PBEKeySpec(pw, salt, ITERATIONS, 256)
}
