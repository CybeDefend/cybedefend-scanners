// Annotated test file for java-jwt-signature-not-verified. Deliberately vulnerable: do not run.
package com.example.jwt;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import com.nimbusds.jwt.PlainJWT;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import javax.crypto.SecretKey;

public class Tokens {
    public Object auth0None(String token) {
        // ruleid: java-jwt-signature-not-verified
        return JWT.require(Algorithm.none()).build().verify(token);
    }

    public Object jjwtUnsigned(String token) {
        // ruleid: java-jwt-signature-not-verified
        return Jwts.parser().parseClaimsJwt(token).getBody();
    }

    public Object jjwtUnsecured(String token) {
        // ruleid: java-jwt-signature-not-verified
        return Jwts.parser().unsecured().build().parseUnsecuredClaims(token).getPayload();
    }

    public Object nimbus(String token) throws Exception {
        // ruleid: java-jwt-signature-not-verified
        return PlainJWT.parse(token).getJWTClaimsSet();
    }

    // --- negatives ---

    public Claims verified(String token, SecretKey key) {
        // ok: java-jwt-signature-not-verified
        return Jwts.parser().verifyWith(key).build().parseSignedClaims(token).getPayload();
    }

    public Claims legacyVerified(String token, byte[] key) {
        // ok: java-jwt-signature-not-verified
        return Jwts.parser().setSigningKey(key).parseClaimsJws(token).getBody();
    }

    public Object auth0Hmac(String token, String secret) {
        // ok: java-jwt-signature-not-verified
        return JWT.require(Algorithm.HMAC256(secret)).build().verify(token);
    }
}
