// Annotated test file for swift-regex-injection. Deliberately vulnerable: do not run.
import Foundation
import Vapor

func routes(_ app: Application) throws {
    app.get("search") { req -> [String] in
        let q = try req.query.get(String.self, at: "q")
        // ruleid: swift-regex-injection
        let re = try NSRegularExpression(pattern: q, options: [.caseInsensitive])
        return names.filter { re.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }
    }

    app.get("prefix", ":prefix") { req -> Bool in
        guard let prefix = req.parameters.get("prefix") else { throw Abort(.badRequest) }
        let text = try req.query.get(String.self, at: "text")
        // ruleid: swift-regex-injection
        return text.range(of: "^\(prefix).*", options: .regularExpression) != nil
    }

    app.post("mask") { req -> String in
        let body = try req.content.decode(MaskRequest.self)
        // ruleid: swift-regex-injection
        return body.text.replacingOccurrences(of: body.mask, with: "***", options: [.regularExpression, .caseInsensitive])
    }

    app.get("swift-regex") { req -> Bool in
        let expr = try req.query.get(String.self, at: "expr")
        // ruleid: swift-regex-injection
        let re = try Regex(expr)
        return "abc".contains(re)
    }

    // --- negatives ---

    app.get("escaped") { req -> [String] in
        let q = try req.query.get(String.self, at: "q")
        // ok: swift-regex-injection
        let re = try NSRegularExpression(pattern: NSRegularExpression.escapedPattern(for: q), options: [])
        return names.filter { re.firstMatch(in: $0, range: NSRange($0.startIndex..., in: $0)) != nil }
    }

    app.get("literal-search") { req -> Bool in
        let q = try req.query.get(String.self, at: "q")
        // Without .regularExpression the text is searched literally.
        // ok: swift-regex-injection
        return "some text".range(of: q, options: .caseInsensitive) != nil
    }

    app.get("subject") { req -> Bool in
        let text = try req.query.get(String.self, at: "text")
        // ok: swift-regex-injection
        return text.range(of: "^[a-z]{1,32}$", options: .regularExpression) != nil
    }

    app.get("count") { req -> Bool in
        let n = try req.query.get(Int.self, at: "n")
        // ok: swift-regex-injection
        return "123".range(of: "^\\d{\(n)}$", options: .regularExpression) != nil
    }
}

func internalPattern(_ configured: String) throws -> NSRegularExpression {
    // ok: swift-regex-injection
    return try NSRegularExpression(pattern: configured)
}

struct MaskRequest: Content {
    var text: String
    var mask: String
}

let names = ["alice", "bob"]
