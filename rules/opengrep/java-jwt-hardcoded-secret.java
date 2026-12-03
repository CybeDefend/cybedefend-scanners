// Annotated test file for java-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
package com.example.jwt;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jose.crypto.MACSigner;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;

public class Signing {
    private static final String SECRET = "s3cr3t-signing-key-that-is-committed";
    private final String configuredSecret;

    public Signing(String configuredSecret) {
        this.configuredSecret = configuredSecret;
    }

    public String auth0() {
        // ruleid: java-jwt-hardcoded-secret
        return JWT.create().withSubject("u").sign(Algorithm.HMAC256("changeme"));
    }

    public String auth0Constant() {
        // ruleid: java-jwt-hardcoded-secret
        return JWT.create().withSubject("u").sign(Algorithm.HMAC512(SECRET));
    }

    public String jjwtLegacy() {
        // ruleid: java-jwt-hardcoded-secret
        return Jwts.builder().setSubject("u").signWith(SignatureAlgorithm.HS256, "bXlzZWNyZXQ=").compact();
    }

    public String jjwtKeys() {
        // ruleid: java-jwt-hardcoded-secret
        return Jwts.builder().subject("u").signWith(Keys.hmacShaKeyFor("0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.UTF_8))).compact();
    }

    public Object parse(String token) {
        // ruleid: java-jwt-hardcoded-secret
        return Jwts.parser().setSigningKey(SECRET).parseClaimsJws(token);
    }

    public Object nimbus() throws Exception {
        // ruleid: java-jwt-hardcoded-secret
        return new MACSigner("a-very-long-hardcoded-hmac-secret-value-1234");
    }

    // --- negatives ---

    public String fromConfig() {
        // ok: java-jwt-hardcoded-secret
        return JWT.create().withSubject("u").sign(Algorithm.HMAC256(configuredSecret));
    }

    public String fromEnv() {
        // ok: java-jwt-hardcoded-secret
        return JWT.create().withSubject("u").sign(Algorithm.HMAC256(System.getenv("JWT_SECRET")));
    }

    public String keysFromConfig() {
        // ok: java-jwt-hardcoded-secret
        return Jwts.builder().subject("u").signWith(Keys.hmacShaKeyFor(configuredSecret.getBytes(StandardCharsets.UTF_8))).compact();
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_jwt_hardcoded_secret {

    void keys() {
        // ruleid: java-jwt-hardcoded-secret
        com.auth0.jwt.algorithms.Algorithm a = com.auth0.jwt.algorithms.Algorithm.HMAC256("another-hardcoded-secret");
        // ok: java-jwt-hardcoded-secret
        com.auth0.jwt.algorithms.Algorithm b = com.auth0.jwt.algorithms.Algorithm.HMAC256(System.getenv("JWT_SECRET"));
    }
}
