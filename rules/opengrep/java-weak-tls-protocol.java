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
