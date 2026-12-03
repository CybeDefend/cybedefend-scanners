// Annotated test file for java-tls-hostname-verification-disabled. Deliberately vulnerable: do not run.
package com.example.tls;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import okhttp3.OkHttpClient;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;
import org.apache.http.conn.ssl.NoopHostnameVerifier;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.HttpClients;

public class Verifiers {
    static class AcceptAll implements HostnameVerifier {
        // ruleid: java-tls-hostname-verification-disabled
        @Override
        public boolean verify(String hostname, SSLSession session) {
            return true;
        }
    }

    public void lambda(HttpsURLConnection conn) {
        // ruleid: java-tls-hostname-verification-disabled
        conn.setHostnameVerifier((host, session) -> true);
    }

    public void globalLambda() {
        // ruleid: java-tls-hostname-verification-disabled
        HttpsURLConnection.setDefaultHostnameVerifier((h, s) -> true);
    }

    public Object apache() {
        // ruleid: java-tls-hostname-verification-disabled
        return HttpClients.custom().setSSLHostnameVerifier(NoopHostnameVerifier.INSTANCE).build();
    }

    public Object okhttp() {
        // ruleid: java-tls-hostname-verification-disabled
        return new OkHttpClient.Builder().hostnameVerifier((hostname, session) -> true).build();
    }

    public Object legacy(javax.net.ssl.SSLContext ctx) {
        // ruleid: java-tls-hostname-verification-disabled
        return new SSLConnectionSocketFactory(ctx, SSLConnectionSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);
    }

    // --- negatives ---

    static class Strict implements HostnameVerifier {
        // ok: java-tls-hostname-verification-disabled
        public boolean verify(String hostname, SSLSession session) {
            return "api.example.com".equals(hostname) && session.isValid();
        }
    }

    public Object apacheDefault() {
        // ok: java-tls-hostname-verification-disabled
        return HttpClients.custom().setSSLHostnameVerifier(new DefaultHostnameVerifier()).build();
    }

    public boolean otherVerify(String token, Object signature) {
        // ok: java-tls-hostname-verification-disabled
        return verifySignature(token, signature);
    }

    private boolean verifySignature(String t, Object s) { return t != null; }
}

// Fully qualified names.
class FullyQualified_java_tls_hostname_verification_disabled {
    javax.net.ssl.HostnameVerifier anonymous() {
        return new javax.net.ssl.HostnameVerifier() {
            // ruleid: java-tls-hostname-verification-disabled
            public boolean verify(String host, javax.net.ssl.SSLSession session) { return true; }
        };
    }

    void lambda() {
        // ruleid: java-tls-hostname-verification-disabled
        javax.net.ssl.HttpsURLConnection.setDefaultHostnameVerifier((host, session) -> true);
    }

    javax.net.ssl.HostnameVerifier delegating(javax.net.ssl.HostnameVerifier base) {
        return new javax.net.ssl.HostnameVerifier() {
            // ok: java-tls-hostname-verification-disabled
            public boolean verify(String host, javax.net.ssl.SSLSession session) { return base.verify(host, session); }
        };
    }
}
