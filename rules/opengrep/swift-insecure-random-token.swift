// Annotated test file for swift-insecure-random-token. Deliberately vulnerable: do not run.
import Foundation
import GameplayKit
import Security

let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

func resetToken() -> String {
    // ruleid: swift-insecure-random-token
    let token = String(format: "%08x%08x", random(), random())
    return token
}

func generateOTP() -> String {
    // ruleid: swift-insecure-random-token
    return String(Int(drand48() * 1_000_000))
}

func makeSessionId() -> String {
    // ruleid: swift-insecure-random-token
    let source = GKMersenneTwisterRandomSource(seed: UInt64(Date().timeIntervalSince1970))
    return (0..<32).map { _ in String(alphabet[source.nextInt(upperBound: alphabet.count)]) }.joined()
}

func inviteCodes() -> [String] {
    var codes: [String] = []
    for _ in 0..<10 {
        // ruleid: swift-insecure-random-token
        var resetCode = String(rand() % 1_000_000)
        resetCode = resetCode.uppercased()
        codes.append(resetCode)
    }
    return codes
}

func secureToken() -> String {
    var bytes = [UInt8](repeating: 0, count: 32)
    // ok: swift-insecure-random-token
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    precondition(status == errSecSuccess)
    return Data(bytes).base64EncodedString()
}

func systemToken() -> String {
    // ok: swift-insecure-random-token
    let token = (0..<32).map { _ in String(alphabet.randomElement()!) }.joined()
    return token
}

func shuffleTiles(_ tiles: [Int]) -> [Int] {
    // Game logic, not a secret.
    // ok: swift-insecure-random-token
    let shuffled = GKRandomSource.sharedRandom().arrayByShufflingObjects(in: tiles) as! [Int]
    return shuffled
}

func jitter() -> Double {
    // ok: swift-insecure-random-token
    let delay = drand48() * 0.5
    return delay
}


// --- adversarial cases ---
func makeResetToken() -> String {
    // ok: swift-insecure-random-token
    let resetToken = UUID().uuidString
    // ok: swift-insecure-random-token
    var bytes = [UInt8](repeating: 0, count: 32)
    _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    return resetToken + Data(bytes).base64EncodedString()
}

func rollDice() -> Int {
    // ok: swift-insecure-random-token
    let face = Int(rand() % 6) + 1
    return face
}

func makeWeakToken() -> String {
    // ruleid: swift-insecure-random-token
    let sessionToken = String(rand())
    return sessionToken
}
