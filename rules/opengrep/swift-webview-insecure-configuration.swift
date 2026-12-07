// Annotated test file for swift-webview-insecure-configuration. Deliberately vulnerable: do not run.
import WebKit

func makeWebView() -> WKWebView {
    let config = WKWebViewConfiguration()
    // ruleid: swift-webview-insecure-configuration
    config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")
    // ruleid: swift-webview-insecure-configuration
    config.setValue(true, forKey: "allowUniversalAccessFromFileURLs")
    // ruleid: swift-webview-insecure-configuration
    config.preferences.javaScriptCanOpenWindowsAutomatically = true
    // ok: swift-webview-insecure-configuration
    config.preferences.javaScriptCanOpenWindowsAutomatically = false
    // ok: swift-webview-insecure-configuration
    config.preferences.setValue(false, forKey: "allowFileAccessFromFileURLs")
    // ok: swift-webview-insecure-configuration
    config.preferences.setValue(true, forKey: "developerExtrasEnabled")
    let web = WKWebView(frame: .zero, configuration: config)
    // ok: swift-webview-insecure-configuration
    web.loadFileURL(Bundle.main.url(forResource: "index", withExtension: "html")!, allowingReadAccessTo: Bundle.main.resourceURL!)
    return web
}
