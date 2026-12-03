// Annotated test file for scala-weak-password-hash. Deliberately vulnerable: do not run.
package example.passwords

import java.security.MessageDigest
import org.apache.commons.codec.digest.DigestUtils
import org.mindrot.jbcrypt.BCrypt

object Accounts {
  def register(password: String): Unit = {
    val md = MessageDigest.getInstance("SHA-256")
    // ruleid: scala-weak-password-hash
    val hash = md.digest(password.getBytes("UTF-8"))
    // ruleid: scala-weak-password-hash
    val hex = DigestUtils.md5Hex(password)
    // ruleid: scala-weak-password-hash
    val sha = DigestUtils.sha1Hex(user.password)
    val md5 = MessageDigest.getInstance("MD5")
    // ruleid: scala-weak-password-hash
    md5.update(newPassword.getBytes)

    // ok: scala-weak-password-hash
    val good = BCrypt.hashpw(password, BCrypt.gensalt(12))
    // ok: scala-weak-password-hash
    val etag = DigestUtils.md5Hex(fileContent)
    // ok: scala-weak-password-hash
    val tokenHash = DigestUtils.sha256Hex(passwordResetToken)
    // ok: scala-weak-password-hash
    val checksum = md.digest(payload)
    // ok: scala-weak-password-hash
    flash.update("password", form.password)
    // ok: scala-weak-password-hash
    Accounts.filter(_.userName === name).map(_.password).update(hashed)
  }
}

// --- Adversarial cases ---
object Round5Passwords {
  // ruleid: scala-weak-password-hash
  def sha256(password: String): Array[Byte] = MessageDigest.getInstance("SHA-256").digest(password.getBytes("UTF-8"))

  // ok: scala-weak-password-hash
  def bcrypt(password: String): String = BCrypt.hashpw(password, BCrypt.gensalt(12))

  // ok: scala-weak-password-hash
  def checksum(file: java.io.File): Array[Byte] = MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file.toPath))

  // ok: scala-weak-password-hash
  def resetTokenDigest(passwordResetToken: String): String = DigestUtils.sha256Hex(passwordResetToken)
}
