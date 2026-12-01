// Annotated test file for kotlin-tls-hostname-verification-disabled. Deliberately vulnerable: do not run.
package com.example.tls

import javax.net.ssl.HostnameVerifier
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSession
import okhttp3.OkHttpClient
import org.apache.http.conn.ssl.NoopHostnameVerifier

class AcceptAll : HostnameVerifier {
    // ruleid: kotlin-tls-hostname-verification-disabled
    override fun verify(hostname: String?, session: SSLSession?): Boolean = true
}

fun clients(conn: HttpsURLConnection) {
    // ruleid: kotlin-tls-hostname-verification-disabled
    val ok = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }.build()
    // ruleid: kotlin-tls-hostname-verification-disabled
    conn.hostnameVerifier = HostnameVerifier { _, _ -> true }
    // ruleid: kotlin-tls-hostname-verification-disabled
    val noop = NoopHostnameVerifier.INSTANCE
    // ok: kotlin-tls-hostname-verification-disabled
    val strict = OkHttpClient.Builder().hostnameVerifier { host, _ -> host == "api.example.com" }.build()
}

class Strict : HostnameVerifier {
    // ok: kotlin-tls-hostname-verification-disabled
    override fun verify(hostname: String?, session: SSLSession?): Boolean = hostname == "api.example.com"
}
