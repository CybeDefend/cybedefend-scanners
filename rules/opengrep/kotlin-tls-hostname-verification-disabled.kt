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

// --- Adversarial cases ---
object Round5Hostnames {
    fun underscores(builder: OkHttpClient.Builder) {
        // ruleid: kotlin-tls-hostname-verification-disabled
        builder.hostnameVerifier { _, _ -> true }
    }

    fun property(connection: HttpsURLConnection) {
        // ruleid: kotlin-tls-hostname-verification-disabled
        connection.hostnameVerifier = HostnameVerifier { _, _ -> true }
    }

    fun defaultVerifier() {
        // ruleid: kotlin-tls-hostname-verification-disabled
        HttpsURLConnection.setDefaultHostnameVerifier { hostname, session -> true }
    }

    fun comparing(builder: OkHttpClient.Builder) {
        // ok: kotlin-tls-hostname-verification-disabled
        builder.hostnameVerifier { hostname, _ -> hostname == "api.example.org" }
    }

    fun delegating(builder: OkHttpClient.Builder) {
        // ok: kotlin-tls-hostname-verification-disabled
        builder.hostnameVerifier { hostname, session -> OkHostnameVerifier.verify(hostname, session) }
    }

    fun unrelatedPredicate(items: List<Item>) {
        // ok: kotlin-tls-hostname-verification-disabled
        items.filter { _ -> true }
    }
}
