// Annotated test file for scala-weak-tls-protocol. Deliberately vulnerable: do not run.
package example.tls

import javax.net.ssl.{SSLContext, SSLSocket}

object Protocols {
  def run(socket: SSLSocket): Unit = {
    // ruleid: scala-weak-tls-protocol
    val ssl = SSLContext.getInstance("SSL")
    // ruleid: scala-weak-tls-protocol
    val tls10 = SSLContext.getInstance("TLSv1")
    // ruleid: scala-weak-tls-protocol
    val tls11 = javax.net.ssl.SSLContext.getInstance("TLSv1.1")
    // ruleid: scala-weak-tls-protocol
    socket.setEnabledProtocols(Array("TLSv1", "TLSv1.2"))

    // ok: scala-weak-tls-protocol
    val tls12 = SSLContext.getInstance("TLSv1.2")
    // ok: scala-weak-tls-protocol
    val tls13 = SSLContext.getInstance("TLSv1.3")
    // ok: scala-weak-tls-protocol
    val generic = SSLContext.getInstance("TLS")
    // ok: scala-weak-tls-protocol
    socket.setEnabledProtocols(Array("TLSv1.3", "TLSv1.2"))
  }
}

// --- Adversarial cases ---
object Round5Protocols {
  // ruleid: scala-weak-tls-protocol
  def withProvider = SSLContext.getInstance("TLSv1.1", "SunJSSE")

  // ok: scala-weak-tls-protocol
  def generic = SSLContext.getInstance("TLS")

  // ok: scala-weak-tls-protocol
  def modern = SSLContext.getInstance("TLSv1.3")

  def engine(e: SSLEngine): Unit = {
    // ok: scala-weak-tls-protocol
    e.setEnabledProtocols(Array("TLSv1.2", "TLSv1.3"))
    // ruleid: scala-weak-tls-protocol
    e.setEnabledProtocols(Array("TLSv1", "TLSv1.2"))
  }
}
