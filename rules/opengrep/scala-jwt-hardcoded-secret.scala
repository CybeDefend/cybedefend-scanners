// Annotated test file for scala-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
package example.jwt

import com.auth0.jwt.algorithms.Algorithm
import io.jsonwebtoken.security.Keys
import pdi.jwt.{Jwt, JwtAlgorithm, JwtCirce, JwtClaim, JwtJson}
import play.api.Configuration

class Tokens(config: Configuration) {
  private val configuredKey = config.get[String]("jwt.secret")

  def issue(claim: JwtClaim, token: String): Unit = {
    // ruleid: scala-jwt-hardcoded-secret
    val t = Jwt.encode(claim, "super-secret-key", JwtAlgorithm.HS256)
    // ruleid: scala-jwt-hardcoded-secret
    val d = JwtJson.decode(token, "changeme", Seq(JwtAlgorithm.HS256))
    // ruleid: scala-jwt-hardcoded-secret
    val c = JwtCirce.decodeJson(token, "s3cr3t", Seq(JwtAlgorithm.HS512))
    // ruleid: scala-jwt-hardcoded-secret
    val alg = Algorithm.HMAC256("my-hmac-secret")
    // ruleid: scala-jwt-hardcoded-secret
    val key = Keys.hmacShaKeyFor("0123456789abcdef0123456789abcdef".getBytes("UTF-8"))

    // ok: scala-jwt-hardcoded-secret
    val t2 = Jwt.encode(claim, configuredKey, JwtAlgorithm.HS256)
    // ok: scala-jwt-hardcoded-secret
    val d2 = JwtJson.decode(token, System.getenv("JWT_KEY"), Seq(JwtAlgorithm.HS256))
    // ok: scala-jwt-hardcoded-secret
    val alg2 = Algorithm.HMAC256(configuredKey)
    // ok: scala-jwt-hardcoded-secret
    val unsigned = Jwt.encode(claim)
    // ok: scala-jwt-hardcoded-secret
    val empty = Jwt.decode(token, "", Seq(JwtAlgorithm.HS256))
  }
}
