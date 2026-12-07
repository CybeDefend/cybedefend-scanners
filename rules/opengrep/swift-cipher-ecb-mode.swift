// Annotated test file for swift-cipher-ecb-mode. Deliberately vulnerable: do not run.
import CommonCrypto
import CryptoKit
import Foundation

func encrypt(data: Data, key: Data) -> Data {
    var out = Data(count: data.count + kCCBlockSizeAES128)
    var moved = 0
    // ruleid: swift-cipher-ecb-mode
    let options = CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode)
    CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), options,
            key.withUnsafeBytes { $0.baseAddress }, key.count, nil,
            data.withUnsafeBytes { $0.baseAddress }, data.count,
            out.withUnsafeMutableBytes { $0.baseAddress }, out.count, &moved)
    return out
}

func cryptor(key: Data) {
    var ref: CCCryptorRef?
    // ruleid: swift-cipher-ecb-mode
    CCCryptorCreateWithMode(CCOperation(kCCEncrypt), CCMode(kCCModeECB), CCAlgorithm(kCCAlgorithmAES), CCPadding(ccPKCS7Padding),
                            nil, key.withUnsafeBytes { $0.baseAddress }, key.count, nil, 0, 0, 0, &ref)
}

func good(data: Data, key: SymmetricKey) throws -> Data {
    // ok: swift-cipher-ecb-mode
    let options = CCOptions(kCCOptionPKCS7Padding)
    _ = options
    // ok: swift-cipher-ecb-mode
    return try AES.GCM.seal(data, using: key).combined!
}


// --- adversarial cases ---
func blockOptions(padded: Bool) -> CCOptions {
    // ok: swift-cipher-ecb-mode
    let cbc = CCOptions(kCCOptionPKCS7Padding)
    // ruleid: swift-cipher-ecb-mode
    let ecb = CCOptions(kCCOptionPKCS7Padding | kCCOptionECBMode)
    return padded ? cbc : ecb
}
