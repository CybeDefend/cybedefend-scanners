// Annotated test file for swift-open-redirect. Deliberately vulnerable: do not run.
import Vapor

struct LoginForm: Content {
    var username: String
    var password: String
    var next: String?
}

func routes(_ app: Application) throws {
    app.get("go") { req -> Response in
        let target = req.query["url"] ?? "/"
        // ruleid: swift-open-redirect
        return req.redirect(to: target)
    }

    app.post("login") { req async throws -> Response in
        let form = try req.content.decode(LoginForm.self)
        // ruleid: swift-open-redirect
        return req.redirect(to: form.next ?? "/", redirectType: .normal)
    }

    app.get("out") { req -> Response in
        guard let dest = req.query["to"] else { throw Abort(.badRequest) }
        // ruleid: swift-open-redirect
        return Response(status: .seeOther, headers: ["Location": dest])
    }

    app.get("hdr") { req -> Response in
        let res = Response(status: .found)
        let ref = req.headers.first(name: "Referer") ?? "/"
        // ruleid: swift-open-redirect
        res.headers.replaceOrAdd(name: .location, value: ref)
        return res
    }

    app.get("posts", ":slug") { req -> Response in
        guard let slug = req.parameters.get("slug") else { throw Abort(.badRequest) }
        // A literal first path segment keeps the redirect on this site.
        // ok: swift-open-redirect
        return req.redirect(to: "/posts/\(slug)/")
    }

    app.get("page") { req -> Response in
        let page = req.query[Int.self, at: "page"] ?? 1
        // ok: swift-open-redirect
        return req.redirect(to: "https://example.com/list?page=\(page)")
    }

    app.get("pkg", ":name") { req -> Response in
        guard let name = req.parameters.get("name") else { throw Abort(.badRequest) }
        // The host comes from the server's own base URL.
        // ok: swift-open-redirect
        return req.redirect(to: "\(req.baseURL)/packages/\(name)")
    }

    app.get("home") { req -> Response in
        // ok: swift-open-redirect
        return req.redirect(to: "/")
    }

    app.get("concat") { req -> Response in
        let rest = req.query["rest"] ?? ""
        // "/" followed by the value can become //evil.example.
        // ruleid: swift-open-redirect
        return req.redirect(to: "/" + rest)
    }
}

func afterLogout(req: Request, configured: String) -> Response {
    // ok: swift-open-redirect
    return req.redirect(to: configured)
}


// --- adversarial cases ---
func afterLogin(req: Request) throws -> Response {
    let next = try req.query.get(String.self, at: "next")
    // ruleid: swift-open-redirect
    return req.redirect(to: next)
}

func afterLoginFixed(req: Request) -> Response {
    // ok: swift-open-redirect
    return req.redirect(to: "/dashboard")
}

func afterLoginById(req: Request) throws -> Response {
    let id = try req.parameters.require("id", as: Int.self)
    // ok: swift-open-redirect
    return req.redirect(to: "/orders/\(id)")
}

// The request URL is only a query value of a fixed target.
func ssoStart(req: Request) -> Response {
    let target = "https://login.example.com/authorize?client_id=app&redirect_uri=\(req.url)"
    // ok: swift-open-redirect
    return req.redirect(to: target)
}

func loginWall(req: Request) -> Response {
    let back = req.url.path
    let target = "/login?next=\(back)"
    // ok: swift-open-redirect
    return req.redirect(to: target)
}

func ssoComponents(req: Request) -> Response {
    var components = URLComponents(string: "https://login.example.com/authorize")!
    components.queryItems = [URLQueryItem(name: "return_to", value: req.url.string)]
    // ok: swift-open-redirect
    return req.redirect(to: components.string!)
}

func hostFromRequest(req: Request) throws -> Response {
    let site = try req.query.get(String.self, at: "site")
    let target = "https://\(site)/welcome"
    // ruleid: swift-open-redirect
    return req.redirect(to: target)
}

func targetThenSuffix(req: Request) throws -> Response {
    let next = try req.query.get(String.self, at: "next")
    let target = "\(next)?from=app"
    // ruleid: swift-open-redirect
    return req.redirect(to: target)
}

// --- Flows that cross a function or a type (cross-file analysis) ---
func openRedirectFlowRoutes(_ app: Application) throws {
    app.get("flow") { req -> String in
        let input = req.query["input"] ?? ""
        // The request value is handed to a top-level function, to a method of
        // a value created here and to a static method.
        openRedirectTopLevel(input)
        let local = OpenRedirectFlowWorker()
        local.run(input)
        OpenRedirectFlowWorker.runStatic(input)
        // A helper that returns its argument keeps the taint.
        let same = openRedirectUnchanged(input)
        // ruleid: swift-open-redirect
        headers.add(name: .location, value: same)
        // A helper that returns a constant, whatever it was given, drops it.
        let constant = openRedirectConstant(input)
        // ok: swift-open-redirect
        headers.add(name: .location, value: constant)
        return "done"
    }
}

struct OpenRedirectFlowController {
    let worker: OpenRedirectFlowWorker

    func handle(req: Request) throws -> String {
        let input = req.query["input"] ?? ""
        // A method of the same type, and a method of a stored property
        // reached through self.
        inner(input)
        self.worker.viaSelf(input)
        return "done"
    }

    func inner(_ value: String) {
        // ruleid: swift-open-redirect
        headers.add(name: .location, value: value)
    }
}

final class OpenRedirectFlowWorker {
    func run(_ value: String) {
        // ruleid: swift-open-redirect
        headers.add(name: .location, value: value)
    }

    static func runStatic(_ value: String) {
        // ruleid: swift-open-redirect
        headers.add(name: .location, value: value)
    }

    func viaSelf(_ value: String) {
        // ruleid: swift-open-redirect
        headers.add(name: .location, value: value)
    }
}

func openRedirectTopLevel(_ value: String) {
    // ruleid: swift-open-redirect
    headers.add(name: .location, value: value)
}

func openRedirectUnchanged(_ value: String) -> String {
    return value
}

func openRedirectConstant(_ value: String) -> String {
    return "fixed"
}
