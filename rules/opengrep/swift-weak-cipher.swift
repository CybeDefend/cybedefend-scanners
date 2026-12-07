// Annotated test file for swift-weak-cipher. Deliberately vulnerable: do not run.
import CommonCrypto
import CryptoKit
import Foundation

func legacyEncrypt(data: Data, key: Data, iv: Data) -> Data {
    var out = Data(count: data.count + kCCBlockSizeDES)
    var moved = 0
    // ruleid: swift-weak-cipher
    let status = CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmDES), CCOptions(kCCOptionPKCS7Padding),
                         key.withUnsafeBytes { $0.baseAddress }, kCCKeySizeDES, iv.withUnsafeBytes { $0.baseAddress },
                         data.withUnsafeBytes { $0.baseAddress }, data.count,
                         out.withUnsafeMutableBytes { $0.baseAddress }, out.count, &moved)
    _ = status
    return out
}

func tripleDES() -> CCAlgorithm {
    // ruleid: swift-weak-cipher
    let alg = CCAlgorithm(kCCAlgorithm3DES)
    return alg
}

func streamCipher() -> UInt32 {
    // ruleid: swift-weak-cipher
    return UInt32(kCCAlgorithmRC4)
}

func modern(data: Data, key: SymmetricKey) throws -> Data {
    // ok: swift-weak-cipher
    let alg = CCAlgorithm(kCCAlgorithmAES)
    _ = alg
    // ok: swift-weak-cipher
    return try AES.GCM.seal(data, using: key).combined!
}


// --- adversarial cases ---
func pickAlgorithm(legacy: Bool) -> CCAlgorithm {
    // ruleid: swift-weak-cipher
    let old = CCAlgorithm(kCCAlgorithm3DES)
    // ok: swift-weak-cipher
    let modern = CCAlgorithm(kCCAlgorithmAES)
    // ok: swift-weak-cipher
    let alsoModern = CCAlgorithm(kCCAlgorithmAES128)
    return legacy ? old : (modern == alsoModern ? modern : alsoModern)
}
