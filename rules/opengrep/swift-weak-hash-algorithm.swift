// Annotated test file for swift-weak-hash-algorithm. Deliberately vulnerable: do not run.
import CommonCrypto
import CryptoKit
import Foundation

func fingerprints(data: Data) -> [String] {
    // ruleid: swift-weak-hash-algorithm
    let md5 = Insecure.MD5.hash(data: data)
    // ruleid: swift-weak-hash-algorithm
    let sha1 = Insecure.SHA1.hash(data: data)
    var digest = [UInt8](repeating: 0, count: Int(CC_MD5_DIGEST_LENGTH))
    data.withUnsafeBytes {
        // ruleid: swift-weak-hash-algorithm
        _ = CC_MD5($0.baseAddress, CC_LONG(data.count), &digest)
    }
    // ruleid: swift-weak-hash-algorithm
    var hasher = Insecure.SHA1()
    hasher.update(data: data)
    // ok: swift-weak-hash-algorithm
    let sha256 = SHA256.hash(data: data)
    return [md5.description, sha1.description, sha256.description]
}


// --- adversarial cases ---
func digests(of blob: Data, name: String) {
    // ruleid: swift-weak-hash-algorithm
    _ = blob.md5()
    // ruleid: swift-weak-hash-algorithm
    _ = name.sha1()
    // ruleid: swift-weak-hash-algorithm
    _ = Digest.md5(blob.bytes)
    // ok: swift-weak-hash-algorithm
    _ = blob.sha256()
    // ok: swift-weak-hash-algorithm
    _ = SHA256.hash(data: blob)
    // ok: swift-weak-hash-algorithm
    _ = SHA512.hash(data: blob)
    // ok: swift-weak-hash-algorithm
    let label = "md5 is not used here"
    print(label)
}
