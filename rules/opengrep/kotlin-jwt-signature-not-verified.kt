// Annotated test file for kotlin-jwt-signature-not-verified. Deliberately vulnerable: do not run.
package com.example.jwt

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.PlainJWT
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jwts
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*
import javax.crypto.SecretKey

class Tokens(private val key: SecretKey) {
    // ruleid: kotlin-jwt-signature-not-verified
    fun auth0None(token: String) = JWT.require(Algorithm.none()).build().verify(token)

    fun auth0NoneVar(token: String): Any {
        // ruleid: kotlin-jwt-signature-not-verified
        val alg = Algorithm.none()
        return JWT.create().withClaim("role", "admin").sign(alg)
    }

    // ruleid: kotlin-jwt-signature-not-verified
    fun jjwtUnsigned(token: String): Any = Jwts.parser().parseClaimsJwt(token).body

    fun jjwtPlain(token: String): String {
        val parser = Jwts.parser()
        // ruleid: kotlin-jwt-signature-not-verified
        return parser.parsePlaintextJwt(token).body
    }

    // ruleid: kotlin-jwt-signature-not-verified
    fun jjwtUnsecured(token: String): Any = Jwts.parser().unsecured().build().parseUnsecuredClaims(token).payload

    // ruleid: kotlin-jwt-signature-not-verified
    fun nimbus(token: String): JWTClaimsSet = PlainJWT.parse(token).jwtClaimsSet

    fun nimbusCreate(claims: JWTClaimsSet): String {
        // ruleid: kotlin-jwt-signature-not-verified
        return PlainJWT(claims).serialize()
    }

    // --- negatives ---

    // ok: kotlin-jwt-signature-not-verified
    fun verified(token: String): Claims = Jwts.parser().verifyWith(key).build().parseSignedClaims(token).payload

    // ok: kotlin-jwt-signature-not-verified
    fun legacyVerified(token: String, raw: ByteArray): Claims = Jwts.parser().setSigningKey(raw).parseClaimsJws(token).body

    // ok: kotlin-jwt-signature-not-verified
    fun auth0Hmac(token: String, secret: String) = JWT.require(Algorithm.HMAC256(secret)).build().verify(token)

    fun comment() {
        // ok: kotlin-jwt-signature-not-verified
        println("never use Algorithm.none() or parseClaimsJwt")
    }
}

fun Application.configureSecurity(secret: String) {
    install(Authentication) {
        jwt("auth-jwt") {
            // ok: kotlin-jwt-signature-not-verified
            verifier(JWT.require(Algorithm.HMAC256(secret)).withAudience("api").build())
            validate { credential -> JWTPrincipal(credential.payload) }
        }
    }
}

// --- Adversarial cases ---

class Round5Tokens(private val key: java.security.Key) {
    fun genericParseOldApi(token: String): Any {
        // ruleid: kotlin-jwt-signature-not-verified
        return Jwts.parser().setSigningKey(key).parse(token).body
    }

    fun genericParseBuilderApi(token: String): Any {
        // ruleid: kotlin-jwt-signature-not-verified
        return Jwts.parserBuilder().setSigningKey(key).build().parse(token).body
    }

    fun signedClaimsOldApi(token: String): Claims {
        // ok: kotlin-jwt-signature-not-verified
        return Jwts.parser().setSigningKey(key).parseClaimsJws(token).body
    }

    fun signedClaimsBuilderApi(token: String): Claims {
        // ok: kotlin-jwt-signature-not-verified
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).body
    }

    fun newApiGenericParse(token: String): Any {
        // ok: kotlin-jwt-signature-not-verified
        return Jwts.parser().verifyWith(secretKey).build().parse(token)
    }

    fun newApiSignedClaims(token: String): Claims {
        // ok: kotlin-jwt-signature-not-verified
        return Jwts.parser().verifyWith(secretKey).build().parseSignedClaims(token).payload
    }

    fun javaJwtVerified(token: String): DecodedJWT {
        // ok: kotlin-jwt-signature-not-verified
        return JWT.require(Algorithm.HMAC256(secret)).build().verify(token)
    }

    fun unrelatedParse(text: String): Any {
        // ok: kotlin-jwt-signature-not-verified
        return jsonParser.parse(text)
    }
}
