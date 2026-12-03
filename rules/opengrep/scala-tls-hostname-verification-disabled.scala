// Annotated test file for scala-tls-hostname-verification-disabled. Deliberately vulnerable: do not run.
package example.tls

import javax.net.ssl.{HostnameVerifier, HttpsURLConnection, SSLSession}

import org.apache.http.conn.ssl.NoopHostnameVerifier

object Verifiers {
  // ruleid: scala-tls-hostname-verification-disabled
  val allowAll = new HostnameVerifier { def verify(host: String, session: SSLSession): Boolean = true }

  object AcceptAll extends HostnameVerifier {
    // ruleid: scala-tls-hostname-verification-disabled
    override def verify(hostname: String, session: SSLSession): Boolean = true
  }

  def setup(conn: HttpsURLConnection): Unit = {
    // ruleid: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((h, s) => true)
    // ruleid: scala-tls-hostname-verification-disabled
    val noop = NoopHostnameVerifier.INSTANCE
  }

  def loose(system: akka.actor.ActorSystem) = {
    // ruleid: scala-tls-hostname-verification-disabled
    com.typesafe.sslconfig.akka.AkkaSSLConfig()(system).mapSettings(s => s.withLoose(s.loose.withDisableHostnameVerification(true)))
  }

  object Strict extends HostnameVerifier {
    // ok: scala-tls-hostname-verification-disabled
    override def verify(hostname: String, session: SSLSession): Boolean = hostname == "api.example.com"
  }

  // ruleid: scala-tls-hostname-verification-disabled
  val apacheNoop = new NoopHostnameVerifier()

  // ok: scala-tls-hostname-verification-disabled
  val strictDefault = org.apache.http.conn.ssl.SSLConnectionSocketFactory.getDefaultHostnameVerifier

  def ok(conn: HttpsURLConnection): Unit = {
    // ok: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((h, s) => h.endsWith(".example.com"))
  }
}

// --- Adversarial cases ---
object Round5Hostnames {
  def underscores(conn: HttpsURLConnection): Unit = {
    // ruleid: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((_, _) => true)
  }

  def typedLambda(conn: HttpsURLConnection): Unit = {
    // ruleid: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((hostname: String, session: SSLSession) => true)
  }

  def comparing(conn: HttpsURLConnection): Unit = {
    // ok: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((hostname, _) => hostname == "api.example.org")
  }

  def delegating(conn: HttpsURLConnection): Unit = {
    // ok: scala-tls-hostname-verification-disabled
    conn.setHostnameVerifier((hostname, session) => defaultVerifier.verify(hostname, session))
  }

  // ok: scala-tls-hostname-verification-disabled
  def verify(order: Order, session: UserSession): Boolean = true
}
