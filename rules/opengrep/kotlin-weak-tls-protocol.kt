// Annotated test file for kotlin-weak-tls-protocol. Deliberately vulnerable: do not run.
package com.example.tls

import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.TlsVersion

class Contexts {
    fun examples() {
        // ruleid: kotlin-weak-tls-protocol
        val a = SSLContext.getInstance("SSLv3")
        // ruleid: kotlin-weak-tls-protocol
        val b = SSLContext.getInstance("TLSv1")
        // ruleid: kotlin-weak-tls-protocol
        val c = SSLContext.getInstance("TLSv1.1")
        // ok: kotlin-weak-tls-protocol
        val d = SSLContext.getInstance("TLS")
        // ok: kotlin-weak-tls-protocol
        val e = SSLContext.getInstance("TLSv1.2")
        // ok: kotlin-weak-tls-protocol
        val f = SSLContext.getInstance("TLSv1.3")
    }

    fun socket(socket: SSLSocket) {
        // ruleid: kotlin-weak-tls-protocol
        socket.enabledProtocols = arrayOf("TLSv1", "TLSv1.2")
        // ruleid: kotlin-weak-tls-protocol
        socket.setEnabledProtocols(arrayOf("TLSv1.1"))
        // ok: kotlin-weak-tls-protocol
        socket.enabledProtocols = arrayOf("TLSv1.3", "TLSv1.2")
    }

    fun okhttp(): OkHttpClient {
        // ruleid: kotlin-weak-tls-protocol
        val legacy = ConnectionSpec.Builder(ConnectionSpec.COMPATIBLE_TLS).tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_1, TlsVersion.TLS_1_0).build()
        // ok: kotlin-weak-tls-protocol
        val modern = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2).build()
        // ok: kotlin-weak-tls-protocol
        return OkHttpClient.Builder().connectionSpecs(listOf(modern, legacy)).build()
    }

    fun comment() {
        // ok: kotlin-weak-tls-protocol
        println("TLSv1 is not allowed")
    }
}

// --- Adversarial cases ---
object Round5Protocols {
    fun withProvider(): SSLContext {
        // ruleid: kotlin-weak-tls-protocol
        return SSLContext.getInstance("TLSv1.1", "SunJSSE")
    }

    fun sslParameters(params: SSLParameters) {
        // ruleid: kotlin-weak-tls-protocol
        params.protocols = arrayOf("TLSv1", "TLSv1.2")
    }

    fun generic(): SSLContext {
        // ok: kotlin-weak-tls-protocol
        return SSLContext.getInstance("TLS")
    }

    fun modern(socket: SSLSocket) {
        // ok: kotlin-weak-tls-protocol
        socket.enabledProtocols = arrayOf("TLSv1.2", "TLSv1.3")
    }

    fun okHttpModern(builder: ConnectionSpec.Builder) {
        // ok: kotlin-weak-tls-protocol
        builder.tlsVersions(TlsVersion.TLS_1_2, TlsVersion.TLS_1_3)
    }
}
