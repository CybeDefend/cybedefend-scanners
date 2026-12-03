// Annotated test file for scala-crypto-weak-cipher. Deliberately vulnerable: do not run.
package example.crypto

import javax.crypto.{Cipher, KeyGenerator, NullCipher, SecretKeyFactory}
import javax.crypto.spec.{DESKeySpec, SecretKeySpec}

object WeakCiphers {
  def run(key: Array[Byte]): Unit = {
    // ruleid: scala-crypto-weak-cipher
    val des = Cipher.getInstance("DES/CBC/PKCS5Padding")
    // ruleid: scala-crypto-weak-cipher
    val tdes = Cipher.getInstance("DESede")
    // ruleid: scala-crypto-weak-cipher
    val rc4 = Cipher.getInstance("RC4")
    // ruleid: scala-crypto-weak-cipher
    val bf = KeyGenerator.getInstance("Blowfish")
    // ruleid: scala-crypto-weak-cipher
    val pbe = SecretKeyFactory.getInstance("PBEWithMD5AndDES")
    // ruleid: scala-crypto-weak-cipher
    val spec = new SecretKeySpec(key, "DES")
    // ruleid: scala-crypto-weak-cipher
    val qualified = javax.crypto.Cipher.getInstance("Blowfish")
    // ruleid: scala-crypto-weak-cipher
    val nul = new NullCipher()
    // ruleid: scala-crypto-weak-cipher
    val dks = new DESKeySpec(key)

    // ok: scala-crypto-weak-cipher
    val gcm = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: scala-crypto-weak-cipher
    val chacha = Cipher.getInstance("ChaCha20-Poly1305")
    // ok: scala-crypto-weak-cipher
    val aesKey = new SecretKeySpec(key, "AES")
    // ok: scala-crypto-weak-cipher
    val pbkdf2 = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
    // ok: scala-crypto-weak-cipher
    val desc = "DES is not used here"
  }
}

// --- Adversarial cases ---
object Round5Ciphers {
  private val Legacy = "DES/CBC/PKCS5Padding"
  final val LegacyConst = "RC4"

  // ruleid: scala-crypto-weak-cipher
  def constantName = Cipher.getInstance(LegacyConst)

  // ruleid: scala-crypto-weak-cipher
  def withProvider = Cipher.getInstance("DESede/CBC/PKCS5Padding", "BC")

  // ok: scala-crypto-weak-cipher
  def modern = Cipher.getInstance("AES/GCM/NoPadding")

  // ok: scala-crypto-weak-cipher
  def chacha = Cipher.getInstance("ChaCha20-Poly1305")

  // ok: scala-crypto-weak-cipher
  def message = "DES is not accepted by this service"
}
