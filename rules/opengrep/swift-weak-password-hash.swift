// Annotated test file for swift-weak-password-hash. Deliberately vulnerable: do not run.
import CommonCrypto
import CryptoKit
import Foundation
import Vapor

struct Signup: Content {
    var email: String
    var password: String
}

func register(req: Request) async throws -> String {
    let form = try req.content.decode(Signup.self)
    // ruleid: swift-weak-password-hash
    let digest = SHA256.hash(data: Data(form.password.utf8))
    // ruleid: swift-weak-password-hash
    let legacy = Insecure.MD5.hash(data: form.password.data(using: .utf8)!)
    // ok: swift-weak-password-hash
    let stored = try await req.password.async.hash(form.password)
    // ok: swift-weak-password-hash
    let bcrypt = try Bcrypt.hash(form.password)
    return "\(digest)\(legacy)\(stored)\(bcrypt)"
}

func local(password: String, passwordData: Data) -> [UInt8] {
    var out = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
    // ruleid: swift-weak-password-hash
    CC_SHA1(passwordData, CC_LONG(passwordData.count), &out)
    // ruleid: swift-weak-password-hash
    let sha = SHA512.hash(data: Data(password.utf8))
    _ = sha
    return out
}

func integrity(file: Data, passwordHint: String) -> String {
    // ok: swift-weak-password-hash
    let sum = SHA256.hash(data: file)
    // ok: swift-weak-password-hash
    let label = SHA256.hash(data: Data("password-reset".utf8))
    return "\(sum)\(label)"
}


// --- PBKDF2 round count ---
func deriveFew(phrase: String, salt: Data, out: UnsafeMutablePointer<UInt8>) {
    let rounds = 500
    // ruleid: swift-weak-password-hash
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), phrase, phrase.utf8.count, [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1), UInt32(rounds), out, 32)
    // ruleid: swift-weak-password-hash
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), phrase, phrase.utf8.count, [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1000, out, 32)
}

func deriveEnough(phrase: String, salt: Data, out: UnsafeMutablePointer<UInt8>, configured: UInt32) {
    // ok: swift-weak-password-hash
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), phrase, phrase.utf8.count, [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600000, out, 32)
    // ok: swift-weak-password-hash
    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), phrase, phrase.utf8.count, [UInt8](salt), salt.count, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), configured, out, 32)
}

func digestOfOtherThings(fileData: Data, password: String) {
    // ok: swift-weak-password-hash
    _ = SHA256.hash(data: fileData)
    // ruleid: swift-weak-password-hash
    _ = SHA256.hash(data: Data(password.utf8))
}
