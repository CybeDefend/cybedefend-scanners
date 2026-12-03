// Annotated test file for java-android-webview-load-intent-url. Deliberately vulnerable: do not run.
package com.example.web;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.WebView;

public class BrowserActivity extends Activity {
    private WebView webView;
    private static final String HOME = "https://app.example.com/";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        String url = getIntent().getStringExtra("url");
        // ruleid: java-android-webview-load-intent-url
        webView.loadUrl(url);
    }

    @Override
    protected void onNewIntent(Intent intent) {
        Uri data = intent.getData();
        // ruleid: java-android-webview-load-intent-url
        webView.loadUrl(data.toString());
    }

    void deepLinkParam() {
        Uri data = getIntent().getData();
        String target = data.getQueryParameter("target");
        // ruleid: java-android-webview-load-intent-url
        webView.loadUrl("https://app.example.com/redirect?to=" + target);
    }

    void html(Intent intent) {
        String body = intent.getStringExtra("html");
        // ruleid: java-android-webview-load-intent-url
        webView.loadDataWithBaseURL(null, body, "text/html", "utf-8", null);
    }

    void constant() {
        // ok: java-android-webview-load-intent-url
        webView.loadUrl(HOME);
    }

    void prefixChecked() {
        String url = getIntent().getStringExtra("url");
        if (url != null && url.startsWith("https://app.example.com/")) {
            // ok: java-android-webview-load-intent-url
            webView.loadUrl(url);
        }
    }

    void hostChecked() {
        Uri uri = getIntent().getData();
        if (uri != null && "app.example.com".equals(uri.getHost())) {
            // ok: java-android-webview-load-intent-url
            webView.loadUrl(uri.toString());
        }
    }

    void validator() {
        String url = getIntent().getStringExtra("url");
        if (isTrustedUrl(url)) {
            // ok: java-android-webview-load-intent-url
            webView.loadUrl(url);
        }
    }

    void flagOnly() {
        boolean dark = getIntent().getBooleanExtra("dark", false);
        // ok: java-android-webview-load-intent-url
        webView.loadUrl(HOME + (dark ? "?theme=dark" : ""));
    }

    boolean isTrustedUrl(String u) { return false; }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_android_webview_load_intent_url {

    void open(android.webkit.WebView webView, android.content.Intent intent) {
        // ruleid: java-android-webview-load-intent-url
        webView.loadUrl(intent.getStringExtra("url"));
        // ok: java-android-webview-load-intent-url
        webView.loadUrl("https://app.example.com/help");
    }
}
