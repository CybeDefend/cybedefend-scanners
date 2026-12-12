// Annotated test file for swift-webview-script-injection. Deliberately vulnerable: do not run.
import SwiftUI
import UIKit
import WebKit

final class AppDelegate: UIResponder, UIApplicationDelegate {
    var webView: WKWebView!

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        let comps = URLComponents(url: url, resolvingAgainstBaseURL: false)
        let name = comps?.queryItems?.first(where: { $0.name == "name" })?.value ?? ""
        // ruleid: swift-webview-script-injection
        webView.evaluateJavaScript("greet('\(name)')")
        // ok: swift-webview-script-injection
        webView.callAsyncJavaScript("greet(name)", arguments: ["name": name], in: nil, in: .page) { _ in }
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("refresh()")
        return true
    }

    func application(_ application: UIApplication, continue userActivity: NSUserActivity, restorationHandler: @escaping ([UIUserActivityRestoring]?) -> Void) -> Bool {
        guard let link = userActivity.webpageURL else { return false }
        // ruleid: swift-webview-script-injection
        webView.loadHTMLString("<a href='\(link.absoluteString)'>open</a>", baseURL: nil)
        return true
    }
}

final class SceneDelegate: UIResponder, UIWindowSceneDelegate {
    var webView: WKWebView!

    func scene(_ scene: UIScene, openURLContexts URLContexts: Set<UIOpenURLContext>) {
        guard let url = URLContexts.first?.url else { return }
        let fragment = url.fragment ?? ""
        // ruleid: swift-webview-script-injection
        webView.evaluateJavaScript("route(\"" + fragment + "\")", completionHandler: nil)
    }
}

final class Bridge: NSObject, WKScriptMessageHandler {
    var webView: WKWebView!

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard let body = message.body as? [String: String], let cb = body["callback"] else { return }
        // ruleid: swift-webview-script-injection
        webView.evaluateJavaScript("\(cb)(true)")
        let count = (message.body as? [Any])?.count ?? 0
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("setCount(\(count))")
    }

    func show(title: String) {
        // Not reached by a deep link or a page message in this function.
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("setTitle('\(title)')")
    }
}

struct ContentView: View {
    let webView = WKWebView()

    var body: some View {
        Text("Hello")
            .onOpenURL { url in
                // Known limit: with the cross-file analysis on, Opengrep 2.1.0 does
                // not analyse the body of a computed property (here `body`).
                // todoruleid: swift-webview-script-injection
                webView.loadHTMLString("<h1>\(url.path)</h1>", baseURL: nil)
            }
    }
}


// --- adversarial cases ---
final class NoteBridge: NSObject, WKScriptMessageHandler {
    var webView: WKWebView!

    func userContentController(_ controller: WKUserContentController, didReceive message: WKScriptMessage) {
        let text = message.body as? String ?? ""
        // ruleid: swift-webview-script-injection
        webView.evaluateJavaScript("showNote('\(text)')")
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("refreshNotes()")
        let count = Int(text) ?? 0
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("setBadge(\(count))")
    }
}

// --- Flows that cross a function or a type (cross-file analysis) ---
class FlowSceneDelegate: UIResponder, UIWindowSceneDelegate {
    var webView: WKWebView!

    func application(_ app: UIApplication, open url: URL, options: [UIApplication.OpenURLOptionsKey: Any] = [:]) -> Bool {
        // The deep link is handed to a method of the delegate, to a
        // top-level function and to another type.
        show(url.absoluteString)
        flowRender(webView, url.absoluteString)
        let presenter = FlowPresenter()
        presenter.present(webView, url.absoluteString)
        let constant = flowTitle(url.absoluteString)
        // ok: swift-webview-script-injection
        webView.evaluateJavaScript("setTitle('" + constant + "')")
        return true
    }

    func show(_ text: String) {
        // ruleid: swift-webview-script-injection
        webView.evaluateJavaScript("show('" + text + "')")
    }
}

final class FlowPresenter {
    func present(_ webView: WKWebView, _ text: String) {
        // ruleid: swift-webview-script-injection
        webView.loadHTMLString("<p>" + text + "</p>", baseURL: nil)
    }
}

func flowRender(_ webView: WKWebView, _ text: String) {
    // ruleid: swift-webview-script-injection
    webView.evaluateJavaScript("render('" + text + "')")
}

func flowTitle(_ text: String) -> String {
    return "fixed"
}

struct FlowContentView: View {
    let webView = WKWebView()

    // The same modifier inside a function is analysed.
    func content() -> some View {
        Text("Hello")
            .onOpenURL { url in
                // ruleid: swift-webview-script-injection
                webView.loadHTMLString("<h1>\(url.path)</h1>", baseURL: nil)
            }
    }
}
