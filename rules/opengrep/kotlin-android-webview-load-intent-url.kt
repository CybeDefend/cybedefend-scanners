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

// --- Adversarial cases ---
class ExtraBrowserActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = findViewById<WebView>(R.id.web)

        val target = intent.data?.getQueryParameter("url")
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(target!!)

        val page = intent.getStringExtra("page") ?: "index"
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl("https://docs.example.org.$page")

        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl("https://docs.example.org/help")

        val tab = intent.getIntExtra("tab", 0)
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl("https://docs.example.org/tabs/$tab")
    }

    fun openChecked(webView: WebView) {
        val uri = intent.data ?: return
        if (uri.host == "docs.example.org") {
            // ok: kotlin-android-webview-load-intent-url
            webView.loadUrl(uri.toString())
        }
    }
}

// --- Flows that cross a function or a class (cross-file analysis) ---
class AndroidWebviewLoadIntentUrlFlowActivity : AppCompatActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val input = intent.getStringExtra("input")!!
        // The Intent extra is handed to a method of the activity, to another
        // class and to a top-level function.
        openPrivate(input)
        AndroidWebviewLoadIntentUrlFlowWorker().open(input)
        androidWebviewLoadIntentUrlTopLevel(input)
        val constant = constantValue(input)
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl(constant)
    }

    private fun openPrivate(value: String) {
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(value)
    }

    private fun constantValue(s: String): String {
        return "fixed"
    }
}

class AndroidWebviewLoadIntentUrlFlowWorker {
    fun open(value: String) {
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(value)
    }
}

fun androidWebviewLoadIntentUrlTopLevel(value: String) {
    // ruleid: kotlin-android-webview-load-intent-url
    webView.loadUrl(value)
}
