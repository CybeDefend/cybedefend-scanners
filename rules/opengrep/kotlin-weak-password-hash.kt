// Annotated test file for kotlin-weak-password-hash. Deliberately vulnerable: do not run.
package com.example.passwords

import com.google.common.hash.Hashing
import org.apache.commons.codec.digest.DigestUtils
import org.springframework.context.annotation.Bean
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder
import org.springframework.security.crypto.password.NoOpPasswordEncoder
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.crypto.password.StandardPasswordEncoder
import java.security.MessageDigest

class PasswordHashing {
    fun md(password: String): ByteArray {
        val md = MessageDigest.getInstance("MD5")
        // ruleid: kotlin-weak-password-hash
        return md.digest(password.toByteArray(Charsets.UTF_8))
    }

    fun sha256(newPassword: CharArray, salt: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update(salt)
        // ruleid: kotlin-weak-password-hash
        md.update(String(newPassword).toByteArray())
        return md.digest()
    }

    // ruleid: kotlin-weak-password-hash
    fun chained(password: String): ByteArray = MessageDigest.getInstance("SHA-1").digest(password.toByteArray())

    fun applied(user: User): ByteArray = MessageDigest.getInstance("SHA-256").run {
        // ruleid: kotlin-weak-password-hash
        digest(user.password.encodeToByteArray())
    }

    fun typed(md: MessageDigest, pwd: String): ByteArray {
        // ruleid: kotlin-weak-password-hash
        md.update(pwd.toByteArray())
        return md.digest()
    }

    // ruleid: kotlin-weak-password-hash
    fun commons(user: User): String = DigestUtils.sha1Hex(user.password)

    // ruleid: kotlin-weak-password-hash
    fun guava(pwd: String): String = Hashing.sha256().hashString(pwd, Charsets.UTF_8).toString()

    // ruleid: kotlin-weak-password-hash
    fun legacyLogin(login: String, pwd: String): String = DigestUtils.md5Hex("$login:$pwd")

    @Bean
    // ruleid: kotlin-weak-password-hash
    fun noop(): PasswordEncoder = NoOpPasswordEncoder.getInstance()

    @Bean
    fun standard(): PasswordEncoder {
        // ruleid: kotlin-weak-password-hash
        return StandardPasswordEncoder("pepper")
    }

    // --- negatives ---

    @Bean
    // ok: kotlin-weak-password-hash
    fun bcrypt(): PasswordEncoder = BCryptPasswordEncoder(12)

    @Bean
    // ok: kotlin-weak-password-hash
    fun argon(): PasswordEncoder = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8()

    // ok: kotlin-weak-password-hash
    fun etag(body: ByteArray): String = DigestUtils.md5Hex(body)

    fun checksum(fileContent: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        // ok: kotlin-weak-password-hash
        return md.digest(fileContent)
    }

    fun resetTokenHash(passwordResetToken: String): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        // ok: kotlin-weak-password-hash
        return md.digest(passwordResetToken.toByteArray())
    }

    fun policy(passwordPolicy: String, other: Hasher): ByteArray {
        // ok: kotlin-weak-password-hash
        val a = MessageDigest.getInstance("SHA-256").digest(passwordPolicy.toByteArray())
        // ok: kotlin-weak-password-hash
        other.digest(passwordPolicy.toByteArray())
        return a
    }

    fun unrelated(password: String, hasher: Hasher): ByteArray {
        // ok: kotlin-weak-password-hash
        return hasher.digest(password.toByteArray())
    }
}

fun Application.digestAuth(users: Map<String, String>) {
    install(Authentication) {
        digest("digest") {
            realm = "api"
            digestProvider { userName, realm ->
                val password = users[userName] ?: return@digestProvider null
                // ok: kotlin-weak-password-hash
                MessageDigest.getInstance("MD5").digest("$userName:$realm:$password".toByteArray())
            }
        }
    }
}

class BreachCheck(private val api: PwnedApi) {
    suspend fun breachCount(password: String): Int {
        // ok: kotlin-weak-password-hash
        val hashed = MessageDigest.getInstance("SHA-1").digest(password.toByteArray()).joinToString("") { "%02x".format(it) }
        val prefix = hashed.substring(0, 5)
        return api.range(prefix).count { (prefix + it).equals(hashed, ignoreCase = true) }
    }

    fun storedHash(password: String): String {
        // ruleid: kotlin-weak-password-hash
        val hashed = MessageDigest.getInstance("SHA-1").digest(password.toByteArray()).joinToString("") { "%02x".format(it) }
        return hashed
    }
}

class User(val password: String)

// --- Adversarial cases ---
class Round5Passwords(private val encoder: PasswordEncoder) {
    fun sha256(password: String): ByteArray =
        // ruleid: kotlin-weak-password-hash
        MessageDigest.getInstance("SHA-256").digest(password.toByteArray())

    fun commonsCodec(userPassword: String): String =
        // ruleid: kotlin-weak-password-hash
        DigestUtils.sha256Hex(userPassword)

    fun bcrypt(password: String): String =
        // ok: kotlin-weak-password-hash
        encoder.encode(password)

    fun argon2(password: String): String =
        // ok: kotlin-weak-password-hash
        Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8().encode(password)

    fun fileChecksum(file: File): ByteArray =
        // ok: kotlin-weak-password-hash
        MessageDigest.getInstance("SHA-256").digest(file.readBytes())

    fun resetTokenDigest(passwordResetToken: String): String =
        // ok: kotlin-weak-password-hash
        DigestUtils.sha256Hex(passwordResetToken)
}
