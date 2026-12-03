// Annotated test file for java-android-webview-file-access. Deliberately vulnerable: do not run.
package com.example.web;

import android.webkit.WebSettings;
import android.webkit.WebView;

public class Viewer {
    void configure(WebView webView, boolean debug) {
        WebSettings s = webView.getSettings();
        s.setJavaScriptEnabled(true);
        // ruleid: java-android-webview-file-access
        s.setAllowUniversalAccessFromFileURLs(true);
        // ruleid: java-android-webview-file-access
        webView.getSettings().setAllowFileAccessFromFileURLs(true);
        // ok: java-android-webview-file-access
        s.setAllowUniversalAccessFromFileURLs(false);
        // ok: java-android-webview-file-access
        s.setAllowFileAccessFromFileURLs(false);
        // ok: java-android-webview-file-access
        s.setAllowFileAccess(false);
        // ok: java-android-webview-file-access
        s.setAllowContentAccess(true);
    }
}

class Viewer2 {
    void more(WebView webView, boolean flag) {
        WebSettings s = webView.getSettings();
        // ok: java-android-webview-file-access
        s.setAllowUniversalAccessFromFileURLs(flag && false);
        // ok: java-android-webview-file-access
        s.setDomStorageEnabled(true);
        // ruleid: java-android-webview-file-access
        webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
    }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_android_webview_file_access {

    void settings(android.webkit.WebView webView) {
        // ruleid: java-android-webview-file-access
        webView.getSettings().setAllowUniversalAccessFromFileURLs(true);
        // ok: java-android-webview-file-access
        webView.getSettings().setAllowUniversalAccessFromFileURLs(false);
    }
}
