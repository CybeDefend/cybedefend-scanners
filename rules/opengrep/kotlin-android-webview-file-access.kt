// Annotated test file for kotlin-android-webview-file-access. Deliberately vulnerable: do not run.
package com.example.web

import android.webkit.WebView

class Viewer {
    fun configure(webView: WebView) {
        webView.settings.javaScriptEnabled = true
        // ruleid: kotlin-android-webview-file-access
        webView.settings.allowUniversalAccessFromFileURLs = true
        // ruleid: kotlin-android-webview-file-access
        webView.settings.setAllowFileAccessFromFileURLs(true)
        with(webView.settings) {
            // ok: kotlin-android-webview-file-access
            allowFileAccess = false
        }
        // ok: kotlin-android-webview-file-access
        webView.settings.allowUniversalAccessFromFileURLs = false
        // ok: kotlin-android-webview-file-access
        webView.settings.allowFileAccessFromFileURLs = false
    }
}

class Round5WebViews {
    fun applyBlock(webView: WebView) {
        webView.settings.apply {
            javaScriptEnabled = true
            // ruleid: kotlin-android-webview-file-access
            allowUniversalAccessFromFileURLs = true
        }
    }

    fun withBlock(webView: WebView) {
        with(webView.settings) {
            // ruleid: kotlin-android-webview-file-access
            allowFileAccessFromFileURLs = true
        }
    }

    fun switchedOff(webView: WebView) {
        webView.settings.apply {
            // ok: kotlin-android-webview-file-access
            allowUniversalAccessFromFileURLs = false
            // ok: kotlin-android-webview-file-access
            allowFileAccessFromFileURLs = false
        }
    }

    fun fromFlag(webView: WebView, trustedContent: Boolean) {
        // ok: kotlin-android-webview-file-access
        webView.settings.allowFileAccess = trustedContent
    }
}
