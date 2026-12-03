// Annotated test file for scala-crypto-static-iv. Deliberately vulnerable: do not run.
package example.crypto

import java.security.SecureRandom
import javax.crypto.spec.{GCMParameterSpec, IvParameterSpec}

object Ivs {
  private val random = new SecureRandom()

  def run(fromMessage: Array[Byte]): Unit = {
    // ruleid: scala-crypto-static-iv
    val a = new IvParameterSpec(Array[Byte](1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))
    // ruleid: scala-crypto-static-iv
    val b = new IvParameterSpec("0123456789abcdef".getBytes("UTF-8"))
    // ruleid: scala-crypto-static-iv
    val c = new GCMParameterSpec(128, new Array[Byte](12))

    val zero = new Array[Byte](16)
    // ruleid: scala-crypto-static-iv
    val d = new IvParameterSpec(zero)

    val fixed = "static-nonce".getBytes("UTF-8")
    // ruleid: scala-crypto-static-iv
    val e = new GCMParameterSpec(128, fixed)

    val iv = new Array[Byte](12)
    random.nextBytes(iv)
    // ok: scala-crypto-static-iv
    val f = new GCMParameterSpec(128, iv)

    // IV read back from the stored message.
    val stored = new Array[Byte](12)
    java.nio.ByteBuffer.wrap(fromMessage).get(stored)
    // ok: scala-crypto-static-iv
    val g2 = new GCMParameterSpec(128, stored)

    // ok: scala-crypto-static-iv
    val g = new IvParameterSpec(fromMessage)

    // ok: scala-crypto-static-iv
    val h = new IvParameterSpec(fromMessage, 0, 16)
  }
}

// --- Adversarial cases ---
object Round5Iv {
  def fresh(key: SecretKey): Cipher = {
    val iv = new Array[Byte](12)
    new SecureRandom().nextBytes(iv)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: scala-crypto-static-iv
    cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, iv))
    cipher
  }

  def fromMessage(key: SecretKey, message: Array[Byte]): Cipher = {
    val iv = message.take(12)
    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: scala-crypto-static-iv
    cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv))
    cipher
  }

  def literal(key: SecretKey): Cipher = {
    val cipher = Cipher.getInstance("AES/CBC/PKCS5Padding")
    // ruleid: scala-crypto-static-iv
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec("0123456789abcdef".getBytes))
    cipher
  }
}
