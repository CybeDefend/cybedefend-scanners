// Annotated test file for swift-vapor-cookie-insecure. Deliberately vulnerable: do not run.
import Vapor

func configure(_ app: Application) {
    app.sessions.configuration.cookieFactory = { sessionID in
        // ruleid: swift-vapor-cookie-insecure
        HTTPCookies.Value(string: sessionID.string, path: "/")
    }
}

func login(req: Request, token: String) -> Response {
    let res = Response(status: .ok)
    // ruleid: swift-vapor-cookie-insecure
    res.cookies["auth"] = HTTPCookies.Value(string: token, isSecure: true, isHTTPOnly: false)
    // ruleid: swift-vapor-cookie-insecure
    res.cookies["remember"] = HTTPCookies.Value(string: token, maxAge: 3600, isHTTPOnly: true)
    // ok: swift-vapor-cookie-insecure
    res.cookies["session"] = HTTPCookies.Value(string: token, maxAge: 3600, isSecure: true, isHTTPOnly: true, sameSite: .lax)
    return res
}
