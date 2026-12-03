// Annotated test file for swift-insecure-deserialization. Deliberately vulnerable: do not run.
import Foundation

final class Draft: NSObject, NSSecureCoding {
    static var supportsSecureCoding: Bool { true }
    var text = ""
    func encode(with coder: NSCoder) { coder.encode(text, forKey: "text") }
    required init?(coder: NSCoder) { text = coder.decodeObject(of: NSString.self, forKey: "text") as String? ?? "" }
}

func load(data: Data, path: String) throws -> Any? {
    // ruleid: swift-insecure-deserialization
    let a = NSKeyedUnarchiver.unarchiveObject(with: data)
    // ruleid: swift-insecure-deserialization
    let b = NSKeyedUnarchiver.unarchiveObject(withFile: path)
    // ruleid: swift-insecure-deserialization
    let c = try NSKeyedUnarchiver.unarchiveTopLevelObjectWithData(data)
    let unarchiver = try NSKeyedUnarchiver(forReadingFrom: data)
    // ruleid: swift-insecure-deserialization
    unarchiver.requiresSecureCoding = false
    // ok: swift-insecure-deserialization
    let d = try NSKeyedUnarchiver.unarchivedObject(ofClass: Draft.self, from: data)
    // ok: swift-insecure-deserialization
    let e = try NSKeyedUnarchiver.unarchivedObject(ofClasses: [Draft.self, NSArray.self], from: data)
    // ok: swift-insecure-deserialization
    unarchiver.requiresSecureCoding = true
    // ok: swift-insecure-deserialization
    let f = try JSONDecoder().decode([String].self, from: data)
    return [a as Any, b as Any, c as Any, d as Any, e as Any, f]
}


// --- adversarial cases ---
func loadProfile(from blob: Data) throws -> Profile? {
    // ok: swift-insecure-deserialization
    let typed = try NSKeyedUnarchiver.unarchivedObject(ofClass: Profile.self, from: blob)
    // ok: swift-insecure-deserialization
    let decoded = try JSONDecoder().decode(ProfileDTO.self, from: blob)
    // ruleid: swift-insecure-deserialization
    let legacy = NSKeyedUnarchiver.unarchiveObject(with: blob) as? Profile
    let reader = try NSKeyedUnarchiver(forReadingFrom: blob)
    // ruleid: swift-insecure-deserialization
    reader.requiresSecureCoding = false
    // ok: swift-insecure-deserialization
    reader.requiresSecureCoding = true
    _ = decoded
    return typed ?? legacy
}
