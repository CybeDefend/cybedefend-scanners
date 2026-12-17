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

// A deep link checked by a guard that leaves the activity when the host is
// not the expected one, then loaded.
class DeepLinkGuardActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        if (intent?.action == Intent.ACTION_VIEW && intent.data != null) {
            if (intent.data?.scheme != "https" || intent.data?.host != "my.example.com") {
                finish()
                return
            }
            val target = intent.data!!.buildUpon().appendQueryParameter("mobile", "1").build()
            // ok: kotlin-android-webview-load-intent-url
            webView.loadUrl(target.toString())
        }
    }
}

// The guard tests something else than the host: the link is still loaded.
class DeepLinkWeakGuardActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        if (intent?.action == Intent.ACTION_VIEW && intent.data != null) {
            if (intent.data?.getQueryParameter("mobile")?.equals("1") == true) {
                finish()
                return
            }
            val target = intent.data!!.buildUpon().appendQueryParameter("mobile", "1").build()
            // ruleid: kotlin-android-webview-load-intent-url
            webView.loadUrl(target.toString())
        }
    }
}

// Compose state. mutableStateOf(x).value keeps the value; the value of a
// block (remember { x }, run { ...; x }) and a delegated property are not
// followed by the engine: the lambda body is analysed apart from the call
// that returns its value.
class ComposeActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        val link = intent.getStringExtra("url")
        val state = mutableStateOf(link)
        // ruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(state.value)
        val remembered = remember { link }
        // todoruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(remembered)
        val computed = run {
            val prefix = "https://"
            link
        }
        // todoruleid: kotlin-android-webview-load-intent-url
        webView.loadUrl(computed)
        val fixed = run {
            val prefix = link
            "https://example.com/"
        }
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl(fixed)
    }
}

@Composable
fun Screen(webView: WebView, intent: Intent) {
    var target by remember { mutableStateOf(intent.getStringExtra("url")) }
    // todoruleid: kotlin-android-webview-load-intent-url
    webView.loadUrl(target)
}

class ComposePlainVar : ComponentActivity() {
    fun f(webView: WebView) {
        var plain = "https://example.com"
        val other = intent.getStringExtra("u")
        // ok: kotlin-android-webview-load-intent-url
        webView.loadUrl(plain)
    }
}
