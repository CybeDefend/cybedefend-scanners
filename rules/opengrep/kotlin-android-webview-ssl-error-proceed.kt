// Annotated test file for kotlin-android-webview-ssl-error-proceed. Deliberately vulnerable: do not run.
package com.example.web

import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient

class InsecureClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        // ruleid: kotlin-android-webview-ssl-error-proceed
        handler?.proceed()
    }
}

class InsecureClient2 : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        // ruleid: kotlin-android-webview-ssl-error-proceed
        handler.proceed()
    }
}

class SafeClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        // ok: kotlin-android-webview-ssl-error-proceed
        handler?.cancel()
    }
}

class CheckedClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        if (pinned(error)) {
            // ok: kotlin-android-webview-ssl-error-proceed
            handler?.proceed()
        } else {
            handler?.cancel()
        }
    }
}

class DialogClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        AlertDialog.Builder(view!!.context)
            // ok: kotlin-android-webview-ssl-error-proceed
            .setPositiveButton("Continue") { _, _ -> handler?.proceed() }
            .setNegativeButton("Cancel") { _, _ -> handler?.cancel() }
            .show()
    }
}

// --- Adversarial cases ---
class Round5Client : WebViewClient() {
    override fun onReceivedSslError(view: WebView?, handler: SslErrorHandler?, error: SslError?) {
        // ok: kotlin-android-webview-ssl-error-proceed
        handler?.cancel()
    }
}

class Round5DebugOnlyClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        if (BuildConfig.DEBUG) {
            // ok: kotlin-android-webview-ssl-error-proceed
            handler.proceed()
        } else {
            handler.cancel()
        }
    }
}

class Round5LoggingClient : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        Log.w("web", "certificate problem: $error")
        // ruleid: kotlin-android-webview-ssl-error-proceed
        handler.proceed()
    }
}
