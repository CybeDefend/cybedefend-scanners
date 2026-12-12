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

// --- Flows that cross a function or a type (cross-file analysis) ---
func regexInjectionFlowRoutes(_ app: Application) throws {
    app.get("flow") { req -> String in
        let input = req.query["input"] ?? ""
        // The request value is handed to a top-level function, to a method of
        // a value created here and to a static method.
        regexInjectionTopLevel(input)
        let local = RegexInjectionFlowWorker()
        local.run(input)
        RegexInjectionFlowWorker.runStatic(input)
        // A helper that returns its argument keeps the taint.
        let same = regexInjectionUnchanged(input)
        // ruleid: swift-regex-injection
        _ = try? NSRegularExpression(pattern: same, options: [])
        // A helper that returns a constant, whatever it was given, drops it.
        let constant = regexInjectionConstant(input)
        // ok: swift-regex-injection
        _ = try? NSRegularExpression(pattern: constant, options: [])
        return "done"
    }
}

struct RegexInjectionFlowController {
    let worker: RegexInjectionFlowWorker

    func handle(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        // A method of the same type, and a method of a stored property
        // reached through self.
        inner(input)
        self.worker.viaSelf(input)
        return "done"
    }

    func inner(_ value: String) {
        // ruleid: swift-regex-injection
        _ = try? NSRegularExpression(pattern: value, options: [])
    }
}

final class RegexInjectionFlowWorker {
    func run(_ value: String) {
        // ruleid: swift-regex-injection
        _ = try? NSRegularExpression(pattern: value, options: [])
    }

    static func runStatic(_ value: String) {
        // ruleid: swift-regex-injection
        _ = try? NSRegularExpression(pattern: value, options: [])
    }

    func viaSelf(_ value: String) {
        // ruleid: swift-regex-injection
        _ = try? NSRegularExpression(pattern: value, options: [])
    }
}

func regexInjectionTopLevel(_ value: String) {
    // ruleid: swift-regex-injection
    _ = try? NSRegularExpression(pattern: value, options: [])
}

func regexInjectionUnchanged(_ value: String) -> String {
    return value
}

func regexInjectionConstant(_ value: String) -> String {
    return "fixed"
}
