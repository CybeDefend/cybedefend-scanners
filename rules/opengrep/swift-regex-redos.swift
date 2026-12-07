// Annotated test file for swift-regex-redos. Deliberately vulnerable: do not run.
import Foundation

func classic(_ value: String) throws -> Bool {
    // ruleid: swift-regex-redos
    let re = try NSRegularExpression(pattern: "^(a+)+$", options: [])
    return re.firstMatch(in: value, range: NSRange(value.startIndex..., in: value)) != nil
}

func words(_ value: String) -> Bool {
    // ruleid: swift-regex-redos
    return value.range(of: "^(\\w+\\s?)*$", options: .regularExpression) != nil
}

func wordsCaseless(_ value: String) -> Bool {
    // ruleid: swift-regex-redos
    return value.range(of: "^([a-z0-9_.-]+)*@example\\.com$", options: [.regularExpression, .caseInsensitive]) != nil
}

func strip(_ value: String) -> String {
    // ruleid: swift-regex-redos
    return value.replacingOccurrences(of: "<!--(.|\\s)*-->", with: "", options: .regularExpression)
}

func swiftRegex(_ value: String) throws -> Bool {
    // ruleid: swift-regex-redos
    let re = try Regex("^(\\d*)*x")
    return value.contains(re)
}

func domain(_ value: String) -> Bool {
    // ok: swift-regex-redos
    return value.range(of: "^([a-z0-9-]+\\.)+[a-z]{2,}$", options: .regularExpression) != nil
}

func separated(_ value: String) throws -> NSRegularExpression {
    // ok: swift-regex-redos
    return try NSRegularExpression(pattern: "^(\\w+\\s+)*$")
}

func possessive(_ value: String) throws -> NSRegularExpression {
    // ok: swift-regex-redos
    return try NSRegularExpression(pattern: "^(\\w++\\s?)*$")
}

func atomic(_ value: String) throws -> NSRegularExpression {
    // ok: swift-regex-redos
    return try NSRegularExpression(pattern: "^(?>\\w+\\s?)*$")
}

func literalSearch(_ value: String) -> Bool {
    // Without .regularExpression the text is searched literally.
    // ok: swift-regex-redos
    return value.range(of: "^(a+)+$") != nil
}

func dynamic(_ value: String, _ pattern: String) throws -> NSRegularExpression {
    // ok: swift-regex-redos
    return try NSRegularExpression(pattern: pattern)
}
