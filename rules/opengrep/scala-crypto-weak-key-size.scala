// Annotated test file for scala-crypto-weak-key-size. Deliberately vulnerable: do not run.
package example.crypto

import java.security.KeyPairGenerator
import java.security.spec.{ECGenParameterSpec, RSAKeyGenParameterSpec}
import javax.crypto.KeyGenerator

object Keys {
  def run(): Unit = {
    val rsa = KeyPairGenerator.getInstance("RSA")
    // ruleid: scala-crypto-weak-key-size
    rsa.initialize(1024)

    val dsa = KeyPairGenerator.getInstance("DSA")
    // ruleid: scala-crypto-weak-key-size
    dsa.initialize(512)

    val ec = KeyPairGenerator.getInstance("EC")
    // ruleid: scala-crypto-weak-key-size
    ec.initialize(160)

    val aes = KeyGenerator.getInstance("AES")
    // ruleid: scala-crypto-weak-key-size
    aes.init(64)

    // ruleid: scala-crypto-weak-key-size
    val spec = new RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4)
    // ruleid: scala-crypto-weak-key-size
    val curve = new ECGenParameterSpec("secp192r1")

    val rsaOk = KeyPairGenerator.getInstance("RSA")
    // ok: scala-crypto-weak-key-size
    rsaOk.initialize(3072)

    val ecOk = KeyPairGenerator.getInstance("EC")
    // ok: scala-crypto-weak-key-size
    ecOk.initialize(256)

    val aesOk = KeyGenerator.getInstance("AES")
    // ok: scala-crypto-weak-key-size
    aesOk.init(256)

    // ok: scala-crypto-weak-key-size
    val curveOk = new ECGenParameterSpec("secp256r1")
  }
}

// --- Adversarial cases ---
object Round5KeySizes {
  def strong(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    // ok: scala-crypto-weak-key-size
    generator.initialize(3072)
    generator.generateKeyPair()
  }

  def curve(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("EC")
    // ok: scala-crypto-weak-key-size
    generator.initialize(256)
    generator.generateKeyPair()
  }

  def legacy(): KeyPair = {
    val generator = KeyPairGenerator.getInstance("RSA")
    // ruleid: scala-crypto-weak-key-size
    generator.initialize(1024)
    generator.generateKeyPair()
  }
}
