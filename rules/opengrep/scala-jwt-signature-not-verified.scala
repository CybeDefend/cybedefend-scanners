// Annotated test file for scala-jwt-signature-not-verified. Deliberately vulnerable: do not run.
package example.jwt

import com.auth0.jwt.algorithms.Algorithm
import io.jsonwebtoken.Jwts
import pdi.jwt.{JwtAlgorithm, JwtJson, JwtOptions}

object Verify {
  def read(token: String, key: String): Unit = {
    // ruleid: scala-jwt-signature-not-verified
    val claims = JwtJson.decode(token, JwtOptions(signature = false))
    // ruleid: scala-jwt-signature-not-verified
    val opts = JwtOptions.DEFAULT.copy(signature = false)
    // ruleid: scala-jwt-signature-not-verified
    val none = Algorithm.none()
    // ruleid: scala-jwt-signature-not-verified
    val unsigned = Jwts.parser().parseClaimsJwt(token)

    // ok: scala-jwt-signature-not-verified
    val verified = JwtJson.decode(token, key, Seq(JwtAlgorithm.HS256))
    // ok: scala-jwt-signature-not-verified
    val noExp = JwtJson.decode(token, key, Seq(JwtAlgorithm.HS256), JwtOptions(expiration = false))
    // ok: scala-jwt-signature-not-verified
    val signed = Jwts.parser().verifyWith(null).build().parseSignedClaims(token)
  }
}
