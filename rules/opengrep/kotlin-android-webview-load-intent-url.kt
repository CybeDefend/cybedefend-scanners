// Annotated test file for kotlin-android-webview-load-intent-url. Deliberately vulnerable: do not run.
package com.example.web

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.webkit.WebView

class BrowserActivity : Activity() {
    private lateinit var webView: WebView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val url = intent.getStringExtra("url")
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(url!!)
    }

    fun deepLink() {
        val target = intent?.data?.getQueryParameter("target")
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl("https://app.example.com/go?to=$target")
    }

    fun dataString() {
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(intent.dataString ?: return)
    }

    fun constant() {
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl("https://app.example.com/")
    }

    fun checked() {
        val url = intent.getStringExtra("url") ?: return
        if (url.startsWith("https://app.example.com/")) {
            // ok: kotlin-android-webview-load-intent-url
            webView.loadUrl(url)
        }
    }

    fun validated() {
        val url = intent.getStringExtra("url") ?: return
        if (isTrusted(url)) {
            // ok: kotlin-android-webview-load-intent-url
            webView.loadUrl(url)
        }
    }

    fun flag() {
        val dark = intent.getBooleanExtra("dark", false)
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl(if (dark) "https://app.example.com/?dark" else "https://app.example.com/")
    }
}
