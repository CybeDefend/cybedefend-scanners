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
