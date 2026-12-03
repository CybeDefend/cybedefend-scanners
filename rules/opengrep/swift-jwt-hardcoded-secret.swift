// Annotated test file for swift-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
import JWT
import JWTKit
import SwiftJWT
import Vapor

func configure(_ app: Application) async throws {
    // ruleid: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: "super-secret-signing-key"))
    // ruleid: swift-jwt-hardcoded-secret
    await app.jwt.keys.add(hmac: "another-hardcoded-secret", digestAlgorithm: .sha256)
    // ruleid: swift-jwt-hardcoded-secret
    let signer = JWTSigner.hs512(key: Data("legacy-secret".utf8))
    _ = signer
    // ruleid: swift-jwt-hardcoded-secret
    let key = HMACKey(from: "inline-hmac-key")
    _ = key

    guard let secret = Environment.get("JWT_SECRET") else {
        fatalError("JWT_SECRET is not set")
    }
    // ok: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: secret))
    // ok: swift-jwt-hardcoded-secret
    await app.jwt.keys.add(hmac: HMACKey(stringLiteral: secret), digestAlgorithm: .sha256)
    let pem = try String(contentsOfFile: "/run/secrets/jwt.pem")
    // ok: swift-jwt-hardcoded-secret
    try await app.jwt.keys.add(ecdsa: ES256PrivateKey(pem: pem))
    // ok: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: ""))
}


// --- adversarial cases ---
func configureSigners(app: Application, fromEnv: String) async throws {
    // ruleid: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: "change-me-in-production"))
    // ok: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: fromEnv))
    // ok: swift-jwt-hardcoded-secret
    app.jwt.signers.use(.hs256(key: Environment.get("JWT_SECRET") ?? ""))
    // ruleid: swift-jwt-hardcoded-secret
    await app.jwt.keys.add(hmac: "change-me-in-production", digestAlgorithm: .sha256)
}
