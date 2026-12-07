// Annotated test file for swift-vapor-cors-credentials-any-origin. Deliberately vulnerable: do not run.
import Vapor

func configure(_ app: Application) throws {
    // ruleid: swift-vapor-cors-credentials-any-origin
    let reflect = CORSMiddleware.Configuration(
        allowedOrigin: .originBased,
        allowedMethods: [.GET, .POST, .PUT, .DELETE],
        allowedHeaders: [.accept, .authorization, .contentType],
        allowCredentials: true
    )
    app.middleware.use(CORSMiddleware(configuration: reflect))

    // ok: swift-vapor-cors-credentials-any-origin
    let publicApi = CORSMiddleware.Configuration(
        allowedOrigin: .originBased,
        allowedMethods: [.GET],
        allowedHeaders: [.accept]
    )
    app.middleware.use(CORSMiddleware(configuration: publicApi))

    // ok: swift-vapor-cors-credentials-any-origin
    let listed = CORSMiddleware.Configuration(
        allowedOrigin: .any(["https://app.example.com"]),
        allowedMethods: [.GET, .POST],
        allowedHeaders: [.authorization],
        allowCredentials: true
    )
    app.middleware.use(CORSMiddleware(configuration: listed))

    // A wildcard is never sent with credentials by browsers.
    // ok: swift-vapor-cors-credentials-any-origin
    let star = CORSMiddleware.Configuration(allowedOrigin: .all, allowedMethods: [.GET], allowedHeaders: [], allowCredentials: true)
    app.middleware.use(CORSMiddleware(configuration: star))
}


// --- adversarial cases ---
func corsVariants() {
    // ok: swift-vapor-cors-credentials-any-origin
    _ = CORSMiddleware.Configuration(allowedOrigin: .custom("https://app.example.com"), allowedMethods: [.GET], allowedHeaders: [.accept], allowCredentials: true)
    // ok: swift-vapor-cors-credentials-any-origin
    _ = CORSMiddleware.Configuration(allowedOrigin: .originBased, allowedMethods: [.GET], allowedHeaders: [.accept])
    // ok: swift-vapor-cors-credentials-any-origin
    _ = CORSMiddleware.Configuration(allowedOrigin: .originBased, allowedMethods: [.GET], allowedHeaders: [.accept], allowCredentials: false)
    // ruleid: swift-vapor-cors-credentials-any-origin
    _ = CORSMiddleware.Configuration(allowedOrigin: .originBased, allowedMethods: [.GET, .POST], allowedHeaders: [.accept, .authorization], allowCredentials: true)
}
