// Annotated test file for scala-hardcoded-crypto-key. Deliberately vulnerable: do not run.
package example.crypto

import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.{Cipher, KeyGenerator, Mac}
import javax.crypto.spec.SecretKeySpec

object Keys {
  private val AesKey = "0123456789abcdef"

  def literal(): Cipher = {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    // ruleid: scala-hardcoded-crypto-key
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec("s3cr3t-k3y-12345".getBytes(StandardCharsets.UTF_8), "AES"))
    c
  }

  def constant(): SecretKeySpec = {
    // ruleid: scala-hardcoded-crypto-key
    new SecretKeySpec(AesKey.getBytes(StandardCharsets.UTF_8), "AES")
  }

  def mac(): Mac = {
    val mac = Mac.getInstance("HmacSHA256")
    // A fixed HMAC key is often a domain-separation label, not a secret: not reported.
    // ok: scala-hardcoded-crypto-key
    mac.init(new SecretKeySpec(Base64.getDecoder.decode("q83vEjRWeJCrze8SNFZ4kA=="), "HmacSHA256"))
    mac
  }

  def bytes(): SecretKeySpec = {
    // ruleid: scala-hardcoded-crypto-key
    new SecretKeySpec(Array[Byte](1, 2, 3, 4, 5, 6, 7, 8), "DES")
  }

  def zeros(): SecretKeySpec = {
    // ruleid: scala-hardcoded-crypto-key
    new SecretKeySpec(new Array[Byte](16), "AES")
  }

  def generated() = {
    val kg = KeyGenerator.getInstance("AES")
    kg.init(256, new SecureRandom())
    // ok: scala-hardcoded-crypto-key
    kg.generateKey()
  }

  def fromConfig(configured: String): SecretKeySpec = {
    // ok: scala-hardcoded-crypto-key
    new SecretKeySpec(Base64.getDecoder.decode(configured), "AES")
  }

  def fromEnv(): SecretKeySpec = {
    // ok: scala-hardcoded-crypto-key
    new SecretKeySpec(sys.env("APP_KEY").getBytes(StandardCharsets.UTF_8), "AES")
  }
}

// --- Adversarial cases ---
object Round5CryptoKeys {
  // ok: scala-hardcoded-crypto-key
  def fromEnvironment = new SecretKeySpec(Base64.getDecoder.decode(sys.env("DATA_KEY")), "AES")

  // ok: scala-hardcoded-crypto-key
  def fromConfig(config: Configuration) = new SecretKeySpec(config.get[String]("crypto.key").getBytes("UTF-8"), "AES")

  // ruleid: scala-hardcoded-crypto-key
  def literal = new SecretKeySpec("0123456789abcdef".getBytes("UTF-8"), "AES")

  // ruleid: scala-hardcoded-crypto-key
  def zeroKey = new SecretKeySpec(new Array[Byte](32), "AES")
}
