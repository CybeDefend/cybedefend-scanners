// Annotated test file for java-weak-tls-protocol. Deliberately vulnerable: do not run.
package com.example.tls;

import javax.net.ssl.SSLContext;

public class Contexts {
    public void examples() throws Exception {
        // ruleid: java-weak-tls-protocol
        SSLContext a = SSLContext.getInstance("SSLv3");
        // ruleid: java-weak-tls-protocol
        SSLContext b = SSLContext.getInstance("TLSv1");
        // ruleid: java-weak-tls-protocol
        SSLContext c = SSLContext.getInstance("TLSv1.1");
        // ok: java-weak-tls-protocol
        SSLContext d = SSLContext.getInstance("TLS");
        // ok: java-weak-tls-protocol
        SSLContext e = SSLContext.getInstance("TLSv1.2");
        // ok: java-weak-tls-protocol
        SSLContext f = SSLContext.getInstance("TLSv1.3");
    }
}

// Fully qualified names.
class FullyQualified_java_weak_tls_protocol {
    void contexts() throws Exception {
        // ruleid: java-weak-tls-protocol
        javax.net.ssl.SSLContext a = javax.net.ssl.SSLContext.getInstance("SSLv3");
        // ruleid: java-weak-tls-protocol
        javax.net.ssl.SSLContext b = javax.net.ssl.SSLContext.getInstance("TLSv1", "SunJSSE");
        // ok: java-weak-tls-protocol
        javax.net.ssl.SSLContext c = javax.net.ssl.SSLContext.getInstance("TLSv1.3");
        // ok: java-weak-tls-protocol
        javax.net.ssl.SSLContext d = javax.net.ssl.SSLContext.getInstance("TLS");
    }
}
