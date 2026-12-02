// Annotated test file for java-android-webview-ssl-error-proceed. Deliberately vulnerable: do not run.
package com.example.web;

import android.app.AlertDialog;
import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class InsecureClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ruleid: java-android-webview-ssl-error-proceed
        handler.proceed();
    }
}

class LoggingClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler h, SslError error) {
        android.util.Log.w("web", "ssl error " + error);
        // ruleid: java-android-webview-ssl-error-proceed
        h.proceed();
    }
}

class CancelClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ok: java-android-webview-ssl-error-proceed
        handler.cancel();
    }
}

class PinnedClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        if (CertificatePinner.matches(error.getCertificate(), error.getUrl())) {
            // ok: java-android-webview-ssl-error-proceed
            handler.proceed();
        } else {
            handler.cancel();
        }
    }
}

class AskUserClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, final SslErrorHandler handler, SslError error) {
        new AlertDialog.Builder(view.getContext())
                .setMessage("The certificate is not trusted. Continue?")
                // ok: java-android-webview-ssl-error-proceed
                .setPositiveButton("Continue", (dialog, which) -> handler.proceed())
                .setNegativeButton("Cancel", (dialog, which) -> handler.cancel())
                .show();
    }
}

class OtherCallback {
    void onDecision(SslErrorHandler handler) {
        // ok: java-android-webview-ssl-error-proceed
        handler.proceed();
    }
}

class ConditionalOneLine extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ok: java-android-webview-ssl-error-proceed
        if (BuildConfig.DEBUG) handler.proceed(); else handler.cancel();
    }
}

class SuperOnly extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        // ok: java-android-webview-ssl-error-proceed
        super.onReceivedSslError(view, handler, error);
    }
}

class AnonymousClient {
    WebViewClient client = new WebViewClient() {
        @Override
        public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
            // ruleid: java-android-webview-ssl-error-proceed
            handler.proceed();
        }
    };
}

class ListenerClient extends WebViewClient {
    @Override
    public void onReceivedSslError(WebView view, final SslErrorHandler handler, SslError error) {
        builder.setPositiveButton("Continue", new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface d, int w) {
                // ok: java-android-webview-ssl-error-proceed
                handler.proceed();
            }
        });
    }
}
