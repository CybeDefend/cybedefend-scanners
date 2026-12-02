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
