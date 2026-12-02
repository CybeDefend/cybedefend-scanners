// Annotated test file for swift-ssrf. Deliberately vulnerable: do not run.
import Foundation
import Vapor
import AsyncHTTPClient

struct Hook: Content {
    var callback: String
}

func routes(_ app: Application) throws {
    app.get("proxy") { req async throws -> ClientResponse in
        let url = req.query["url"] ?? ""
        // ruleid: swift-ssrf
        return try await req.client.get(URI(string: url))
    }

    app.post("hook") { req async throws -> HTTPStatus in
        let hook = try req.content.decode(Hook.self)
        // ruleid: swift-ssrf
        _ = try await req.client.post(URI(string: hook.callback))
        return .ok
    }

    app.get("preview") { req async throws -> String in
        guard let link = req.query["link"], let u = URL(string: link) else { throw Abort(.badRequest) }
        // ruleid: swift-ssrf
        let (data, _) = try await URLSession.shared.data(from: u)
        return String(decoding: data, as: UTF8.self)
    }

    app.get("ahc") { req async throws -> String in
        let target = req.headers.first(name: "X-Target") ?? ""
        // ruleid: swift-ssrf
        var request = HTTPClientRequest(url: "https://" + target + "/status")
        request.method = .GET
        _ = try await HTTPClient.shared.execute(request, timeout: .seconds(5))
        return "ok"
    }

    app.get("avatar") { req async throws -> ClientResponse in
        let user = req.query["user"] ?? ""
        // The host is fixed; only the path changes.
        // ok: swift-ssrf
        return try await req.client.get(URI(scheme: .https, host: "avatars.example.com", path: "/u/" + user))
    }

    app.get("item") { req async throws -> ClientResponse in
        let id = req.query[Int.self, at: "id"] ?? 0
        // ok: swift-ssrf
        return try await req.client.get(URI(string: "https://api.example.com/items/\(id)"))
    }

    app.get("const") { req async throws -> ClientResponse in
        // ok: swift-ssrf
        return try await req.client.get("https://api.example.com/health")
    }
}

func refresh(client: Client, feed: String) async throws {
    // Not reached by the request in this function.
    // ok: swift-ssrf
    _ = try await client.get(URI(string: feed))
}
