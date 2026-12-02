// Annotated test file for swift-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
import CryptoKit
import Foundation
import Vapor

struct WebhookController {
    let apiKey: String

    func github(_ req: Request, secret: SymmetricKey) throws -> Bool {
        let signature = req.headers.first(name: "X-Hub-Signature-256") ?? ""
        let body = req.body.data.map { Data(buffer: $0) } ?? Data()
        let expected = "sha256=" + HMAC<SHA256>.authenticationCode(for: body, using: secret).map { String(format: "%02x", $0) }.joined()
        // ruleid: swift-timing-unsafe-secret-comparison
        return signature == expected
    }

    func raw(body: Data, key: SymmetricKey, provided: Data) -> Bool {
        // ruleid: swift-timing-unsafe-secret-comparison
        return Data(HMAC<SHA256>.authenticationCode(for: body, using: key)) == provided
    }

    func key(_ req: Request) -> Bool {
        // ruleid: swift-timing-unsafe-secret-comparison
        return req.headers.first(name: "X-Api-Key") != apiKey
    }

    func reset(user: User, token: String) -> Bool {
        // ruleid: swift-timing-unsafe-secret-comparison
        return user.resetToken == token
    }

    // --- safe shapes ---

    func safe(body: Data, key: SymmetricKey, provided: Data) -> Bool {
        // ok: swift-timing-unsafe-secret-comparison
        return HMAC<SHA256>.isValidAuthenticationCode(provided, authenticating: body, using: key)
    }

    func metadata(token: String?, tokenType: String, signature: String) -> Bool {
        // ok: swift-timing-unsafe-secret-comparison
        if token == nil { return false }
        // ok: swift-timing-unsafe-secret-comparison
        if tokenType == "Bearer" { return true }
        // ok: swift-timing-unsafe-secret-comparison
        return signature.count == 64
    }

    func checksum(digest: Data, expectedDigest: Data) -> Bool {
        // ok: swift-timing-unsafe-secret-comparison
        return digest == expectedDigest
    }

    func changed(oldToken: String, accessToken: String) -> Bool {
        // ok: swift-timing-unsafe-secret-comparison
        return accessToken != oldToken
    }
}
