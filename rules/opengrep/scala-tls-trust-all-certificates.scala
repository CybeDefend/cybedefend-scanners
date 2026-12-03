// Annotated test file for scala-tls-trust-all-certificates. Deliberately vulnerable: do not run.
package example.tls

import java.security.cert.X509Certificate
import javax.net.ssl.X509TrustManager

import com.typesafe.sslconfig.akka.AkkaSSLConfig
import io.netty.handler.ssl.util.InsecureTrustManagerFactory

object TrustAll extends X509TrustManager {
  override def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
  // ruleid: scala-tls-trust-all-certificates
  override def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
  override def getAcceptedIssuers: Array[X509Certificate] = Array.empty
}

class TrustAll2 extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  // ruleid: scala-tls-trust-all-certificates
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  def getAcceptedIssuers: Array[X509Certificate] = null
}

class Pinned(delegate: X509TrustManager) extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = delegate.checkClientTrusted(chain, authType)
  // ok: scala-tls-trust-all-certificates
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {
    delegate.checkServerTrusted(chain, authType)
  }
  def getAcceptedIssuers: Array[X509Certificate] = delegate.getAcceptedIssuers
}

class Rejecting extends X509TrustManager {
  def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = ()
  // ok: scala-tls-trust-all-certificates
  def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit =
    throw new java.security.cert.CertificateException("pinning failed")
  def getAcceptedIssuers: Array[X509Certificate] = Array.empty
}

object Clients {
  // ruleid: scala-tls-trust-all-certificates
  val netty = InsecureTrustManagerFactory.INSTANCE

  // ruleid: scala-tls-trust-all-certificates
  val apache = org.apache.http.ssl.SSLContexts.custom().loadTrustMaterial(null, TrustAllStrategy.INSTANCE).build()
  // ruleid: scala-tls-trust-all-certificates
  val selfSigned = new TrustSelfSignedStrategy()
  // ok: scala-tls-trust-all-certificates
  val defaults = javax.net.ssl.SSLContext.getDefault

  def loose(system: akka.actor.ActorSystem) = {
    // ruleid: scala-tls-trust-all-certificates
    AkkaSSLConfig()(system).mapSettings(s => s.withLoose(s.loose.withAcceptAnyCertificate(true)))
    // ok: scala-tls-trust-all-certificates
    AkkaSSLConfig()(system).mapSettings(s => s.withLoose(s.loose.withAcceptAnyCertificate(false)))
  }
}

// --- Adversarial cases ---
object Round5Trust {
  val commentOnly = new X509TrustManager {
    def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
    // ruleid: scala-tls-trust-all-certificates
    def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {
      // accept everything
    }
    def getAcceptedIssuers: Array[X509Certificate] = Array.empty
  }

  val delegating = new X509TrustManager {
    def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = default.checkClientTrusted(chain, authType)
    // ok: scala-tls-trust-all-certificates
    def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = default.checkServerTrusted(chain, authType)
    def getAcceptedIssuers: Array[X509Certificate] = default.getAcceptedIssuers
  }

  val pinning = new X509TrustManager {
    def checkClientTrusted(chain: Array[X509Certificate], authType: String): Unit = {}
    // ok: scala-tls-trust-all-certificates
    def checkServerTrusted(chain: Array[X509Certificate], authType: String): Unit = {
      if (!chain.exists(_.getPublicKey == pinnedKey)) throw new CertificateException("unexpected certificate")
    }
    def getAcceptedIssuers: Array[X509Certificate] = Array.empty
  }
}
