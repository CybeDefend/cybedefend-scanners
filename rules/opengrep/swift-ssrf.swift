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


// --- adversarial cases ---
func preview(req: Request) async throws -> ClientResponse {
    let target = try req.query.get(String.self, at: "url")
    // ruleid: swift-ssrf
    return try await req.client.get(URI(string: target))
}

func previewFixedHost(req: Request) async throws -> ClientResponse {
    let page = try req.query.get(Int.self, at: "page")
    // ok: swift-ssrf
    return try await req.client.get(URI(string: "https://api.example.com/items?page=\(page)"))
}

func previewOwnConfig(req: Request, settings: Settings) async throws -> ClientResponse {
    // ok: swift-ssrf
    return try await req.client.get(URI(string: settings.upstreamURL))
}

// --- reverse proxy: only a path that starts with "/" is appended to the configured upstream ---
func forward(request: Request, upstream: String, client: HTTPClient) async throws -> HTTPClientResponse? {
    let rest = request.uri.description.dropFirst(4)
    guard rest.first == nil || rest.first == "/" else { return nil }
    // ok: swift-ssrf
    let outgoing = HTTPClientRequest(url: "\(upstream)\(rest)")
    return try await client.execute(outgoing, timeout: .seconds(30))
}

func forwardAnywhere(request: Request, client: HTTPClient) async throws -> HTTPClientResponse? {
    let rest = request.uri.description.dropFirst(4)
    // ruleid: swift-ssrf
    let outgoing = HTTPClientRequest(url: "\(rest)")
    return try await client.execute(outgoing, timeout: .seconds(30))
}

// --- Flows that cross a function or a type (cross-file analysis) ---
func ssrfFlowRoutes(_ app: Application) throws {
    app.get("flow") { req -> String in
        let input = req.query["input"] ?? ""
        // The request value is handed to a top-level function, to a method of
        // a value created here and to a static method.
        ssrfTopLevel(input)
        let local = SsrfFlowWorker()
        local.run(input)
        SsrfFlowWorker.runStatic(input)
        // A helper that returns its argument keeps the taint.
        let same = ssrfUnchanged(input)
        // ruleid: swift-ssrf
        _ = HTTPClientRequest(url: same)
        // A helper that returns a constant, whatever it was given, drops it.
        let constant = ssrfConstant(input)
        // ok: swift-ssrf
        _ = HTTPClientRequest(url: constant)
        return "done"
    }
}

struct SsrfFlowController {
    let worker: SsrfFlowWorker

    func handle(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        // A method of the same type, and a method of a stored property
        // reached through self.
        inner(input)
        self.worker.viaSelf(input)
        return "done"
    }

    func inner(_ value: String) {
        // ruleid: swift-ssrf
        _ = HTTPClientRequest(url: value)
    }

    // Known limits of the cross-function analysis in Swift: a stored property
    // called without self, an argument label that differs from the parameter
    // name, and an extension method.
    func limits(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        worker.viaImplicitSelf(input)
        ssrfLabelled(with: input)
        input.ssrfExtension()
        return "done"
    }
}

final class SsrfFlowWorker {
    func run(_ value: String) {
        // ruleid: swift-ssrf
        _ = HTTPClientRequest(url: value)
    }

    static func runStatic(_ value: String) {
        // ruleid: swift-ssrf
        _ = HTTPClientRequest(url: value)
    }

    func viaSelf(_ value: String) {
        // ruleid: swift-ssrf
        _ = HTTPClientRequest(url: value)
    }

    func viaImplicitSelf(_ value: String) {
        // todoruleid: swift-ssrf
        _ = HTTPClientRequest(url: value)
    }
}

func ssrfTopLevel(_ value: String) {
    // ruleid: swift-ssrf
    _ = HTTPClientRequest(url: value)
}

func ssrfUnchanged(_ value: String) -> String {
    return value
}

func ssrfConstant(_ value: String) -> String {
    return "fixed"
}

func ssrfLabelled(with value: String) {
    // todoruleid: swift-ssrf
    _ = HTTPClientRequest(url: value)
}

extension String {
    func ssrfExtension() {
        // todoruleid: swift-ssrf
        _ = HTTPClientRequest(url: self)
    }
}
