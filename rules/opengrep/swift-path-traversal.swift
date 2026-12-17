// Annotated test file for swift-path-traversal. Deliberately vulnerable: do not run.
import Foundation
import Vapor

let uploads = "/var/app/uploads/"

func routes(_ app: Application) throws {
    app.get("files", ":name") { req async throws -> Response in
        guard let name = req.parameters.get("name") else { throw Abort(.badRequest) }
        // ruleid: swift-path-traversal
        return req.fileio.streamFile(at: uploads + name)
    }

    app.get("raw") { req async throws -> String in
        let path = req.query["path"] ?? ""
        // ruleid: swift-path-traversal
        let data = FileManager.default.contents(atPath: "\(uploads)\(path)")
        return String(decoding: data ?? Data(), as: UTF8.self)
    }

    app.delete("files") { req async throws -> HTTPStatus in
        let body = try req.content.decode(DeleteRequest.self)
        // ruleid: swift-path-traversal
        try FileManager.default.removeItem(atPath: uploads + body.file)
        return .ok
    }

    app.post("upload") { req async throws -> HTTPStatus in
        let file = try req.content.decode(Upload.self)
        let target = URL(fileURLWithPath: uploads).appendingPathComponent(file.filename).path
        // ruleid: swift-path-traversal
        try file.data.write(toFile: target)
        return .ok
    }

    app.get("text") { req async throws -> String in
        guard let rel: String = req.query["f"] else { throw Abort(.badRequest) }
        // ruleid: swift-path-traversal
        return try String(contentsOfFile: uploads + rel, encoding: .utf8)
    }

    app.get("safe", ":name") { req async throws -> Response in
        guard let name = req.parameters.get("name") else { throw Abort(.badRequest) }
        let base = URL(fileURLWithPath: name).lastPathComponent
        // ok: swift-path-traversal
        return req.fileio.streamFile(at: uploads + base)
    }

    app.get("byid") { req async throws -> Response in
        let id = req.query[UUID.self, at: "id"]!
        // ok: swift-path-traversal
        return req.fileio.streamFile(at: uploads + id.uuidString + ".pdf")
    }

    app.get("static") { req async throws -> Response in
        // ok: swift-path-traversal
        return req.fileio.streamFile(at: uploads + "index.html")
    }
}

func cleanup(name: String) throws {
    // Not reached by the request in this function.
    // ok: swift-path-traversal
    try FileManager.default.removeItem(atPath: uploads + name)
}


// --- checks that real handlers write ---
func downloadChecked(req: Request) throws -> Response {
    let name = try req.query.get(String.self, at: "name")
    guard !name.contains("..") else { throw Abort(.forbidden) }
    // ok: swift-path-traversal
    return req.fileio.streamFile(at: "/srv/files/" + name)
}

func downloadContained(req: Request) throws -> Response {
    let name = try req.query.get(String.self, at: "name")
    let target = URL(fileURLWithPath: "/srv/files").appendingPathComponent(name)
    guard target.standardizedFileURL.path.hasPrefix("/srv/files/") else { throw Abort(.forbidden) }
    // ok: swift-path-traversal
    return req.fileio.streamFile(at: target.path)
}

func downloadUnchecked(req: Request) throws -> Response {
    let name = try req.query.get(String.self, at: "name")
    guard !name.isEmpty else { throw Abort(.badRequest) }
    // ruleid: swift-path-traversal
    return req.fileio.streamFile(at: "/srv/files/" + name)
}

func downloadFromUrlPath(req: Request) -> Response {
    var path = req.url.path
    while path.hasPrefix("/") {
        path = String(path.dropFirst())
    }
    // ruleid: swift-path-traversal
    return req.fileio.streamFile(at: "/srv/public/" + (path.removingPercentEncoding ?? path))
}

func downloadDecodedAfterCheck(req: Request) throws -> Response {
    let raw = req.url.path
    guard !raw.contains("../") else { throw Abort(.forbidden) }
    /* the check ran on the still-encoded text: %2e%2e passes it and is decoded here */
    // todoruleid: swift-path-traversal
    return req.fileio.streamFile(at: "/srv/public/" + (raw.removingPercentEncoding ?? raw))
}

// --- Flows that cross a function or a type (cross-file analysis) ---
func pathTraversalFlowRoutes(_ app: Application) throws {
    app.get("flow") { req -> String in
        let input = req.query["input"] ?? ""
        // The request value is handed to a top-level function, to a method of
        // a value created here and to a static method.
        pathTraversalTopLevel(input)
        let local = PathTraversalFlowWorker()
        local.run(input)
        PathTraversalFlowWorker.runStatic(input)
        // A helper that returns its argument keeps the taint.
        let same = pathTraversalUnchanged(input)
        // ruleid: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + same)
        // A helper that returns a constant, whatever it was given, drops it.
        let constant = pathTraversalConstant(input)
        // ok: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + constant)
        return "done"
    }
}

struct PathTraversalFlowController {
    let worker: PathTraversalFlowWorker

    func handle(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        // A method of the same type, and a method of a stored property
        // reached through self.
        inner(input)
        self.worker.viaSelf(input)
        return "done"
    }

    func inner(_ value: String) {
        // ruleid: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + value)
    }
}

final class PathTraversalFlowWorker {
    func run(_ value: String) {
        // ruleid: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + value)
    }

    static func runStatic(_ value: String) {
        // ruleid: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + value)
    }

    func viaSelf(_ value: String) {
        // ruleid: swift-path-traversal
        _ = FileManager.default.contents(atPath: "/var/app/uploads/" + value)
    }
}

func pathTraversalTopLevel(_ value: String) {
    // ruleid: swift-path-traversal
    _ = FileManager.default.contents(atPath: "/var/app/uploads/" + value)
}

func pathTraversalUnchanged(_ value: String) -> String {
    return value
}

func pathTraversalConstant(_ value: String) -> String {
    return "fixed"
}

// A path built by a one-line method of the same type, called through self.
final class OneLineHelperController {
    let root = "/var/app/uploads/"

    func under(_ name: String) -> String { root + name }

    func number(_ name: String) -> String { root + String(Int(name) ?? 0) }

    func boot(_ app: Application) {
        app.get("one-line", ":name") { req async throws -> Response in
            let name = req.parameters.get("name") ?? ""
            let path = self.under(name)
            // ruleid: swift-path-traversal
            return req.fileio.streamFile(at: path)
        }
        app.get("one-line-ok", ":name") { req async throws -> Response in
            let name = req.parameters.get("name") ?? ""
            let path = self.number(name)
            // ok: swift-path-traversal
            return req.fileio.streamFile(at: path)
        }
    }
}
