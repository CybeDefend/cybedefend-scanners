// Annotated test file for kotlin-tls-trust-all-certificates. Deliberately vulnerable: do not run.
package com.example.tls

import io.netty.handler.ssl.util.InsecureTrustManagerFactory
import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager
import org.apache.http.conn.ssl.TrustAllStrategy
import org.apache.http.ssl.SSLContexts

class TrustAll : X509TrustManager {
    // ok: kotlin-tls-trust-all-certificates
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) {}

    // ruleid: kotlin-tls-trust-all-certificates
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {}

    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

val anonymous = object : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    // ruleid: kotlin-tls-trust-all-certificates
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) = Unit
    override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
}

// ruleid: kotlin-tls-trust-all-certificates
val apache = SSLContexts.custom().loadTrustMaterial(null, TrustAllStrategy.INSTANCE).build()

// ruleid: kotlin-tls-trust-all-certificates
val lambda = SSLContexts.custom().loadTrustMaterial(null) { _, _ -> true }.build()

// ruleid: kotlin-tls-trust-all-certificates
val netty = InsecureTrustManagerFactory.INSTANCE

// ok: kotlin-tls-trust-all-certificates
val defaults = SSLContexts.custom().loadTrustMaterial(java.security.KeyStore.getInstance("PKCS12"), null).build()

class Delegating(private val delegate: X509TrustManager) : X509TrustManager {
    override fun checkClientTrusted(chain: Array<out X509Certificate>?, authType: String?) =
        delegate.checkClientTrusted(chain, authType)

    // ok: kotlin-tls-trust-all-certificates
    override fun checkServerTrusted(chain: Array<out X509Certificate>?, authType: String?) {
        delegate.checkServerTrusted(chain, authType)
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = delegate.acceptedIssuers
}

// --- Adversarial cases ---
object Round5Trust {
    val commentOnly = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        // ruleid: kotlin-tls-trust-all-certificates
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            // accept everything
        }
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    fun underscoreLambda(builder: SSLContextBuilder) {
        // ruleid: kotlin-tls-trust-all-certificates
        builder.loadTrustMaterial(null) { _, _ -> true }
    }

    val delegating = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) = default.checkClientTrusted(chain, authType)
        // ok: kotlin-tls-trust-all-certificates
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            default.checkServerTrusted(chain, authType)
        }
        override fun getAcceptedIssuers(): Array<X509Certificate> = default.acceptedIssuers
    }

    val pinning = object : X509TrustManager {
        override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
        // ok: kotlin-tls-trust-all-certificates
        override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
            if (chain.none { it.publicKey == pinnedKey }) throw CertificateException("unexpected certificate")
        }
        override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
    }

    fun keyStoreBacked(builder: SSLContextBuilder, trustStore: KeyStore) {
        // ok: kotlin-tls-trust-all-certificates
        builder.loadTrustMaterial(trustStore, null)
    }
}
