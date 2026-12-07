// Annotated test file for java-android-webview-javascript-interface. Deliberately vulnerable: do not run.
package com.example.web;

import android.webkit.JavascriptInterface;
import android.webkit.WebView;

public class Bridge {
    @JavascriptInterface
    public String token() { return "secret"; }

    void attach(WebView webView, String url) {
        webView.getSettings().setJavaScriptEnabled(true);
        // ruleid: java-android-webview-javascript-interface
        webView.addJavascriptInterface(new Bridge(), "Android");
        webView.loadUrl(url);
    }

    void detach(WebView webView) {
        // ok: java-android-webview-javascript-interface
        webView.removeJavascriptInterface("Android");
    }

    void messageListener(WebView webView) {
        // ok: java-android-webview-javascript-interface
        WebViewCompat.addWebMessageListener(webView, "bridge", java.util.Set.of("https://app.example.com"), (v, m, o, main, r) -> { });
    }
}

class MoreBridges {
    void field(WebView view, Object api) {
        // ruleid: java-android-webview-javascript-interface
        view.addJavascriptInterface(api, "NativeApi");
    }

    void anonymous(WebView view) {
        // ruleid: java-android-webview-javascript-interface
        view.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void close() { }
        }, "host");
    }

    void unrelated(Registry registry) {
        // ok: java-android-webview-javascript-interface
        registry.addInterface(new Bridge(), "Android");
        // ok: java-android-webview-javascript-interface
        String doc = "call webView.addJavascriptInterface(obj, name) only for trusted pages";
    }
}
