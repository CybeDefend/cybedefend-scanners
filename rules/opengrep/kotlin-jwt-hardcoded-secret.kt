// Annotated test file for kotlin-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
package com.example.jwt

import com.auth0.jwt.JWT
import com.auth0.jwt.algorithms.Algorithm
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.MACVerifier
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import io.jsonwebtoken.security.Keys
import io.ktor.server.application.*
import io.ktor.server.auth.*
import io.ktor.server.auth.jwt.*

private const val TOP_SECRET = "top-level-committed-signing-key-0123456789"

class Signing(private val configuredSecret: String) {
    companion object {
        const val SECRET = "s3cr3t-signing-key-that-is-committed"
        private val OTHER = "another-committed-hmac-key-0123456789abcdef"
    }

    // ruleid: kotlin-jwt-hardcoded-secret
    fun auth0(): String = JWT.create().withSubject("u").sign(Algorithm.HMAC256("changeme"))

    // ruleid: kotlin-jwt-hardcoded-secret
    fun auth0Constant(): String = JWT.create().withSubject("u").sign(Algorithm.HMAC512(SECRET))

    // ruleid: kotlin-jwt-hardcoded-secret
    fun auth0TopLevel(): String = JWT.create().withSubject("u").sign(Algorithm.HMAC384(TOP_SECRET))

    fun auth0Local(): String {
        val key = "local-committed-key-0123456789abcdef0123"
        // ruleid: kotlin-jwt-hardcoded-secret
        return JWT.create().withSubject("u").sign(Algorithm.HMAC256(key))
    }

    // ruleid: kotlin-jwt-hardcoded-secret
    fun jjwtLegacy(): String = Jwts.builder().setSubject("u").signWith(SignatureAlgorithm.HS256, "bXlzZWNyZXQ=").compact()

    // ruleid: kotlin-jwt-hardcoded-secret
    fun jjwtKeys(): String = Jwts.builder().subject("u").signWith(Keys.hmacShaKeyFor("0123456789abcdef0123456789abcdef".toByteArray(Charsets.UTF_8))).compact()

    // ruleid: kotlin-jwt-hardcoded-secret
    fun jjwtKeysEncode(): String = Jwts.builder().subject("u").signWith(Keys.hmacShaKeyFor(OTHER.encodeToByteArray())).compact()

    // ruleid: kotlin-jwt-hardcoded-secret
    fun parse(token: String): Any = Jwts.parser().setSigningKey(SECRET).parseClaimsJws(token)

    // ruleid: kotlin-jwt-hardcoded-secret
    fun nimbus(): Any = MACSigner("a-very-long-hardcoded-hmac-secret-value-1234")

    // ruleid: kotlin-jwt-hardcoded-secret
    fun nimbusVerifier(): Any = MACVerifier("a-very-long-hardcoded-hmac-secret-value-1234".toByteArray())

    // --- negatives ---

    // ok: kotlin-jwt-hardcoded-secret
    fun fromConfig(): String = JWT.create().withSubject("u").sign(Algorithm.HMAC256(configuredSecret))

    // ok: kotlin-jwt-hardcoded-secret
    fun fromEnv(): String = JWT.create().withSubject("u").sign(Algorithm.HMAC256(System.getenv("JWT_SECRET")))

    // ok: kotlin-jwt-hardcoded-secret
    fun keysFromConfig(): String = Jwts.builder().subject("u").signWith(Keys.hmacShaKeyFor(configuredSecret.toByteArray())).compact()

    // ok: kotlin-jwt-hardcoded-secret
    fun rsa(pub: java.security.interfaces.RSAPublicKey): Any = Algorithm.RSA256(pub, null)

    // ok: kotlin-jwt-hardcoded-secret
    fun nimbusFromSecret(secret: ByteArray): Any = MACSigner(secret)

    fun reassigned(fromVault: String): String {
        var key = "placeholder"
        key = fromVault
        // ok: kotlin-jwt-hardcoded-secret
        return JWT.create().sign(Algorithm.HMAC256(key))
    }
}

fun Application.configureSecurity() {
    val secret = environment.config.property("jwt.secret").getString()
    install(Authentication) {
        jwt("auth-jwt") {
            // ok: kotlin-jwt-hardcoded-secret
            verifier(JWT.require(Algorithm.HMAC256(secret)).withIssuer("issuer").build())
        }
        jwt("legacy") {
            // ruleid: kotlin-jwt-hardcoded-secret
            verifier(JWT.require(Algorithm.HMAC256("ktor-sample-secret")).build())
        }
    }
}

object TokenService {
    private const val KEY = "object-level-committed-hmac-key-0123456789"

    // ruleid: kotlin-jwt-hardcoded-secret
    fun issue(): String = JWT.create().sign(Algorithm.HMAC256(KEY))
}

class Holder {
    private val hmacKey = "property-committed-hmac-key-0123456789ab"
    private var rotating = "placeholder"

    // ruleid: kotlin-jwt-hardcoded-secret
    fun issue(): String = JWT.create().sign(Algorithm.HMAC256(hmacKey))

    // ok: kotlin-jwt-hardcoded-secret
    fun issueRotating(): String = JWT.create().sign(Algorithm.HMAC256(rotating))
}

// --- Adversarial cases ---
class Round5JwtKeys(private val properties: JwtProperties) {
    fun environment(): Algorithm =
        // ok: kotlin-jwt-hardcoded-secret
        Algorithm.HMAC256(System.getenv("JWT_SECRET"))

    fun configured(): Algorithm =
        // ok: kotlin-jwt-hardcoded-secret
        Algorithm.HMAC512(properties.secret)

    fun keyPair(publicKey: RSAPublicKey, privateKey: RSAPrivateKey): Algorithm =
        // ok: kotlin-jwt-hardcoded-secret
        Algorithm.RSA256(publicKey, privateKey)

    fun literalBytes(): Algorithm =
        // ruleid: kotlin-jwt-hardcoded-secret
        Algorithm.HMAC384("s3cr3t-signing-key".toByteArray(Charsets.UTF_8))

    fun nimbus(): MACSigner =
        // ruleid: kotlin-jwt-hardcoded-secret
        MACSigner("0123456789abcdef0123456789abcdef")
}
