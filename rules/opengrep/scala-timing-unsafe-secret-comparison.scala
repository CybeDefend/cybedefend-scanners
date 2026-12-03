// Annotated test file for scala-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
package controllers

import java.security.MessageDigest
import javax.crypto.Mac
import play.api.mvc._

class Webhooks(cc: ControllerComponents, apiKey: String) extends AbstractController(cc) {

  def github(request: Request[String], mac: Mac): Boolean = {
    val signature = request.headers.get("X-Hub-Signature-256").getOrElse("")
    val expected = "sha256=" + mac.doFinal(request.body.getBytes("UTF-8")).map("%02x".format(_)).mkString
    // ruleid: scala-timing-unsafe-secret-comparison
    signature == expected
  }

  def raw(mac: Mac, body: Array[Byte], provided: Array[Byte]): Boolean = {
    // ruleid: scala-timing-unsafe-secret-comparison
    mac.doFinal(body).sameElements(provided)
  }

  def key(request: RequestHeader): Boolean = {
    // ruleid: scala-timing-unsafe-secret-comparison
    request.headers.get("X-Api-Key").contains(apiKey) || request.getQueryString("api_key").get != apiKey
  }

  def reset(user: User, token: String): Boolean = {
    // ruleid: scala-timing-unsafe-secret-comparison
    user.resetToken == token
  }

  // --- safe shapes ---

  def safe(mac: Mac, body: Array[Byte], header: String): Boolean = {
    // ok: scala-timing-unsafe-secret-comparison
    MessageDigest.isEqual(mac.doFinal(body), header.getBytes("UTF-8"))
  }

  def metadata(token: String, tokenType: String, signature: String): Boolean = {
    // ok: scala-timing-unsafe-secret-comparison
    if (token == null) return false
    // ok: scala-timing-unsafe-secret-comparison
    if (tokenType == "Bearer") return true
    // ok: scala-timing-unsafe-secret-comparison
    signature.length == 64
  }

  def checksum(digest: Array[Byte], expectedDigest: Array[Byte]): Boolean = {
    // ok: scala-timing-unsafe-secret-comparison
    digest.sameElements(expectedDigest)
  }

  def lexer(token: String, lastToken: String): Boolean = {
    // ok: scala-timing-unsafe-secret-comparison
    token == lastToken
  }
}

// --- Adversarial cases ---
object Round5Webhooks {
  def constantTime(expectedSignature: Array[Byte], provided: Array[Byte]): Boolean =
    // ok: scala-timing-unsafe-secret-comparison
    MessageDigest.isEqual(expectedSignature, provided)

  def presenceOnly(signatureHeader: Option[String]): Boolean =
    // ok: scala-timing-unsafe-secret-comparison
    signatureHeader.isEmpty

  def kindOfToken(tokenType: String): Boolean =
    // ok: scala-timing-unsafe-secret-comparison
    tokenType == "Bearer"
}
