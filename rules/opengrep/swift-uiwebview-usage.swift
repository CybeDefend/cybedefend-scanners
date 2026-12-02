// Annotated test file for swift-uiwebview-usage. Deliberately vulnerable: do not run.
import UIKit
import WebKit

final class HelpController: UIViewController {
    // ruleid: swift-uiwebview-usage
    var webView: UIWebView!
    // ok: swift-uiwebview-usage
    var modern: WKWebView!

    override func viewDidLoad() {
        super.viewDidLoad()
        // ruleid: swift-uiwebview-usage
        let legacy = UIWebView(frame: view.bounds)
        view.addSubview(legacy)
        // ok: swift-uiwebview-usage
        let web = WKWebView(frame: view.bounds)
        view.addSubview(web)
    }
}

// ok: swift-uiwebview-usage
let migrationNote = "UIWebView was replaced"
