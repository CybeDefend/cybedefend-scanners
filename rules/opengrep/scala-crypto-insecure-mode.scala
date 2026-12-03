// Annotated test file for scala-crypto-insecure-mode. Deliberately vulnerable: do not run.
package example.crypto

import javax.crypto.Cipher

object Modes {
  def run(): Unit = {
    // ruleid: scala-crypto-insecure-mode
    val ecb = Cipher.getInstance("AES/ECB/PKCS5Padding")
    // ruleid: scala-crypto-insecure-mode
    val defaultMode = Cipher.getInstance("AES")
    // ruleid: scala-crypto-insecure-mode
    val rsaDefault = Cipher.getInstance("RSA")
    // ruleid: scala-crypto-insecure-mode
    val rsaPkcs1 = Cipher.getInstance("RSA/ECB/PKCS1Padding")
    // ruleid: scala-crypto-insecure-mode
    val rsaRaw = javax.crypto.Cipher.getInstance("RSA/NONE/NoPadding", "BC")

    // ok: scala-crypto-insecure-mode
    val gcm = Cipher.getInstance("AES/GCM/NoPadding")
    // ok: scala-crypto-insecure-mode
    val ctr = Cipher.getInstance("AES/CTR/NoPadding")
    // ok: scala-crypto-insecure-mode
    val oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")
    // ok: scala-crypto-insecure-mode
    val chacha = Cipher.getInstance("ChaCha20-Poly1305")
  }
}

// --- Adversarial cases ---
object Round5Modes {
  // ruleid: scala-crypto-insecure-mode
  def withProvider = Cipher.getInstance("AES/ECB/PKCS7Padding", "BC")

  // ok: scala-crypto-insecure-mode
  def rsaOaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")

  // ok: scala-crypto-insecure-mode
  def cbc = Cipher.getInstance("AES/CBC/PKCS5Padding")

  // ok: scala-crypto-insecure-mode
  def gcm = Cipher.getInstance("AES/GCM/NoPadding")
}
