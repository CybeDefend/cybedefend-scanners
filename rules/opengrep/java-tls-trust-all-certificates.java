// Annotated test file for java-tls-trust-all-certificates. Deliberately vulnerable: do not run.
package com.example.tls;

import io.netty.handler.ssl.SslContextBuilder;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import javax.net.ssl.X509TrustManager;
import org.apache.http.conn.ssl.TrustAllStrategy;
import org.apache.http.conn.ssl.TrustSelfSignedStrategy;
import org.apache.http.ssl.SSLContexts;

public class TrustAll implements X509TrustManager {
    // ok: java-tls-trust-all-certificates
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) {
    }

    // ruleid: java-tls-trust-all-certificates
    @Override
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() {
        return new X509Certificate[0];
    }

    public X509TrustManager anonymous() {
        return new X509TrustManager() {
            public void checkClientTrusted(X509Certificate[] c, String a) {}
            // ruleid: java-tls-trust-all-certificates
            public void checkServerTrusted(X509Certificate[] c, String a) throws CertificateException {}
            public X509Certificate[] getAcceptedIssuers() { return null; }
        };
    }

    public Object apache() throws Exception {
        // ruleid: java-tls-trust-all-certificates
        return SSLContexts.custom().loadTrustMaterial(null, TrustAllStrategy.INSTANCE).build();
    }

    public Object apacheLambda() throws Exception {
        // ruleid: java-tls-trust-all-certificates
        return SSLContexts.custom().loadTrustMaterial(null, (chain, authType) -> true).build();
    }

    public Object selfSigned() throws Exception {
        // ruleid: java-tls-trust-all-certificates
        return SSLContexts.custom().loadTrustMaterial(new TrustSelfSignedStrategy()).build();
    }

    public Object netty() throws Exception {
        // ruleid: java-tls-trust-all-certificates
        return SslContextBuilder.forClient().trustManager(InsecureTrustManagerFactory.INSTANCE).build();
    }
}

class PinningTrustManager implements X509TrustManager {
    private final X509TrustManager delegate;

    PinningTrustManager(X509TrustManager delegate) {
        this.delegate = delegate;
    }

    public void checkClientTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        delegate.checkClientTrusted(chain, authType);
    }

    // ok: java-tls-trust-all-certificates
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
        delegate.checkServerTrusted(chain, authType);
        if (!pinMatches(chain[0])) {
            throw new CertificateException("pin mismatch");
        }
    }

    public X509Certificate[] getAcceptedIssuers() {
        return delegate.getAcceptedIssuers();
    }

    public Object privateCa(java.security.KeyStore trustStore) throws Exception {
        // ok: java-tls-trust-all-certificates
        return SSLContexts.custom().loadTrustMaterial(trustStore, null).build();
    }

    private boolean pinMatches(X509Certificate c) { return true; }
}

// Adversarial cases (fully qualified names, look-alikes, safe twins).
class Round5_java_tls_trust_all_certificates {
    void builders(org.apache.http.ssl.SSLContextBuilder b, java.security.KeyStore pinned) throws Exception {
        // ruleid: java-tls-trust-all-certificates
        b.loadTrustMaterial(null, new org.apache.http.conn.ssl.TrustAllStrategy());
        // ruleid: java-tls-trust-all-certificates
        b.loadTrustMaterial(null, (chain, authType) -> true);
        // ok: java-tls-trust-all-certificates
        b.loadTrustMaterial(pinned, null);
    }
}
