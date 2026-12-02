// Annotated test file for scala-insecure-random. Deliberately vulnerable: do not run.
package example.random

import java.security.SecureRandom
import java.util.concurrent.ThreadLocalRandom
import scala.util.Random

object Tokens {
  private val secure = new SecureRandom()

  def issue(): Unit = {
    // ruleid: scala-insecure-random
    val resetToken = Random.alphanumeric.take(32).mkString
    // ruleid: scala-insecure-random
    val sessionId = scala.util.Random.nextLong().toString
    // ruleid: scala-insecure-random
    val otp: Int = Random.nextInt(1000000)
    // ruleid: scala-insecure-random
    val apiKey = new Random().nextString(24)
    // ruleid: scala-insecure-random
    val salt = ThreadLocalRandom.current().nextLong()
  }

  def generatePassword(): String =
    // ruleid: scala-insecure-random
    Random.alphanumeric.take(12).mkString

  def ok(): Unit = {
    val bytes = new Array[Byte](32)
    secure.nextBytes(bytes)
    // ok: scala-insecure-random
    val resetToken = java.util.Base64.getUrlEncoder.withoutPadding.encodeToString(bytes)
    // ok: scala-insecure-random
    val jitter = Random.nextInt(500)
    // ok: scala-insecure-random
    val shuffled = Random.shuffle(List(1, 2, 3))
    // ok: scala-insecure-random
    val nonce = secure.nextLong()
  }

  def pickColor(): String =
    // ok: scala-insecure-random
    Random.shuffle(List("red", "green")).head
}
