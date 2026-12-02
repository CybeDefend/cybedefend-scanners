// Annotated test file for swift-hardcoded-crypto-key. Deliberately vulnerable: do not run.
import CryptoKit
import CryptoSwift
import Foundation

enum Vault {
    // ruleid: swift-hardcoded-crypto-key
    static let key = SymmetricKey(data: "0123456789abcdef0123456789abcdef".data(using: .utf8)!)
    // ruleid: swift-hardcoded-crypto-key
    static let other = SymmetricKey(data: Data("s3cr3t-k3y-material-0000000000000".utf8))
    // ruleid: swift-hardcoded-crypto-key
    static let raw = SymmetricKey(data: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08])
    // ruleid: swift-hardcoded-crypto-key
    static let b64 = SymmetricKey(data: Data(base64Encoded: "q83vEjRWeJCrze8SNFZ4kKvN7xI0VniQq83vEjRWeJA=")!)

    static func legacy(_ data: [UInt8]) throws -> [UInt8] {
        // ruleid: swift-hardcoded-crypto-key
        let aes = try AES(key: Array("0123456789abcdef".utf8), blockMode: GCM(iv: AES.randomIV(12)), padding: .noPadding)
        return try aes.encrypt(data)
    }

    static func mac(_ data: [UInt8]) throws -> [UInt8] {
        // ruleid: swift-hardcoded-crypto-key
        return try HMAC(key: "webhook-signing-secret", variant: .sha2(.sha256)).authenticate(data)
    }

    static func fresh() -> SymmetricKey {
        // ok: swift-hardcoded-crypto-key
        return SymmetricKey(size: .bits256)
    }

    static func fromKeychain(_ stored: Data) -> SymmetricKey {
        // ok: swift-hardcoded-crypto-key
        return SymmetricKey(data: stored)
    }

    static func derived(password: String, salt: Data) -> SymmetricKey {
        let input = SymmetricKey(data: Data(password.utf8))
        // ok: swift-hardcoded-crypto-key
        return HKDF<SHA256>.deriveKey(inputKeyMaterial: input, salt: salt, outputByteCount: 32)
    }

    static func fromEnv() -> SymmetricKey {
        let secret = ProcessInfo.processInfo.environment["APP_KEY"] ?? ""
        // ok: swift-hardcoded-crypto-key
        return SymmetricKey(data: Data(secret.utf8))
    }
}
