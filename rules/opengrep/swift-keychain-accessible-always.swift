// Annotated test file for swift-keychain-accessible-always. Deliberately vulnerable: do not run.
import Foundation
import Security
import KeychainAccess

func save(token: String) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrAccount as String: "session",
        // ruleid: swift-keychain-accessible-always
        kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        kSecValueData as String: Data(token.utf8),
    ]
    SecItemAdd(query as CFDictionary, nil)
}

func saveDevice(token: String) {
    var query: [String: Any] = [kSecClass as String: kSecClassGenericPassword]
    // ruleid: swift-keychain-accessible-always
    query[kSecAttrAccessible as String] = kSecAttrAccessibleAlwaysThisDeviceOnly
    query[kSecValueData as String] = Data(token.utf8)
    SecItemAdd(query as CFDictionary, nil)
}

func wrapper(token: String) throws {
    // ruleid: swift-keychain-accessible-always
    let keychain = Keychain(service: "com.example.app").accessibility(.always)
    try keychain.set(token, key: "token")
    // ok: swift-keychain-accessible-always
    let safe = Keychain(service: "com.example.app").accessibility(.whenUnlockedThisDeviceOnly)
    try safe.set(token, key: "token")
}

func good(token: String) {
    let query: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        // ok: swift-keychain-accessible-always
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: Data(token.utf8),
    ]
    SecItemAdd(query as CFDictionary, nil)
    // ok: swift-keychain-accessible-always
    let background = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    _ = background
}

// ok: swift-keychain-accessible-always
let note = "never use kSecAttrAccessibleAlways"


// --- adversarial cases ---
func storeToken(_ token: Data) {
    let strict: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        // ok: swift-keychain-accessible-always
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: token,
    ]
    let loose: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        // ruleid: swift-keychain-accessible-always
        kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        kSecValueData as String: token,
    ]
    // ok: swift-keychain-accessible-always
    let afterUnlock = kSecAttrAccessibleAfterFirstUnlock
    SecItemAdd(strict as CFDictionary, nil)
    SecItemAdd(loose as CFDictionary, nil)
    _ = afterUnlock
}
