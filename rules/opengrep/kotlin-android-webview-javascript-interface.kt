// Annotated test file for kotlin-android-webview-javascript-interface. Deliberately vulnerable: do not run.
package com.example.web

import android.webkit.WebView

class Bridge {
    fun attach(webView: WebView?, view2: WebView) {
        // ruleid: kotlin-android-webview-javascript-interface
        webView?.addJavascriptInterface(this, "Android")
        // ruleid: kotlin-android-webview-javascript-interface
        view2.addJavascriptInterface(JsApi(), "api")
        // ok: kotlin-android-webview-javascript-interface
        view2.removeJavascriptInterface("api")
    }
}

class MoreBridges(private val registry: Registry) {
    fun anonymous(view: WebView) {
        // ruleid: kotlin-android-webview-javascript-interface
        view.addJavascriptInterface(object {
            @JavascriptInterface
            fun close() {}
        }, "host")
    }

    fun unrelated() {
        // ok: kotlin-android-webview-javascript-interface
        registry.addInterface(Bridge(), "Android")
        // ok: kotlin-android-webview-javascript-interface
        val doc = "webView.addJavascriptInterface(obj, name)"
    }
}
