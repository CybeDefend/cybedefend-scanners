// Annotated test file for rust-tls-verification-disabled. Deliberately vulnerable: do not run.
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use std::sync::Arc;

fn reqwest_client() -> reqwest::Client {
    // ruleid: rust-tls-verification-disabled
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap()
}

fn reqwest_hostnames() {
    // ruleid: rust-tls-verification-disabled
    let c = reqwest::blocking::Client::builder().danger_accept_invalid_hostnames(true).build();
}

fn native() {
    let mut b = native_tls::TlsConnector::builder();
    // ruleid: rust-tls-verification-disabled
    b.danger_accept_invalid_certs(true);
}

fn openssl_none() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    // ruleid: rust-tls-verification-disabled
    builder.set_verify(SslVerifyMode::NONE);
    // ruleid: rust-tls-verification-disabled
    builder.set_verify_callback(SslVerifyMode::PEER, |_, _| true);
}

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    // ruleid: rust-tls-verification-disabled
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
}

fn ureq_agent() {
    // ruleid: rust-tls-verification-disabled
    let tls = ureq::tls::TlsConfig::builder().disable_verification(true).build();
}

// ---- negatives ----

fn default_client() -> reqwest::Client {
    // ok: rust-tls-verification-disabled
    reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap()
}

// switched by an explicit operator setting
fn configurable(cfg: &Config) -> reqwest::Client {
    // ok: rust-tls-verification-disabled
    reqwest::Client::builder().danger_accept_invalid_certs(cfg.tls_insecure).build().unwrap()
}

fn guarded(insecure: bool) {
    let mut b = reqwest::Client::builder();
    if insecure {
        // ok: rust-tls-verification-disabled
        b = b.danger_accept_invalid_certs(true);
    }
}

fn private_ca(pem: &[u8]) -> reqwest::Client {
    let cert = reqwest::Certificate::from_pem(pem).unwrap();
    // ok: rust-tls-verification-disabled
    reqwest::Client::builder().add_root_certificate(cert).build().unwrap()
}

fn openssl_peer() {
    let mut builder = SslConnector::builder(SslMethod::tls()).unwrap();
    // ok: rust-tls-verification-disabled
    builder.set_verify(SslVerifyMode::PEER);
}

// a pinning verifier that checks the certificate
impl ServerCertVerifier for PinnedVerifier {
    // ok: rust-tls-verification-disabled
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        if sha256(end_entity.as_ref()) != self.pin {
            return Err(rustls::Error::General("pin mismatch".into()));
        }
        Ok(ServerCertVerified::assertion())
    }
}

// Known limit: an inline test module cannot be told apart; tests/ folders are excluded.
#[cfg(test)]
mod tests {
    fn test_client() {
        // todook: rust-tls-verification-disabled
        reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
    }
}

// ---- Adversarial cases ----

fn r5_opt_in(cfg: &Settings) -> reqwest::Client {
    // The operator's setting decides; verification stays on by default.
    // ok: rust-tls-verification-disabled
    reqwest::Client::builder().danger_accept_invalid_certs(cfg.insecure_skip_verify).build().unwrap()
}

fn r5_always() -> reqwest::Client {
    // ruleid: rust-tls-verification-disabled
    reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
}

fn r5_hostnames() -> reqwest::Client {
    // ruleid: rust-tls-verification-disabled
    reqwest::ClientBuilder::new().danger_accept_invalid_hostnames(true).build().unwrap()
}

fn r5_explicit_false() -> reqwest::Client {
    // ok: rust-tls-verification-disabled
    reqwest::Client::builder().danger_accept_invalid_certs(false).build().unwrap()
}

// --- A unit-test module is not shipped ---

#[cfg(test)]
mod tests {
    #[test]
    fn r6_test_client() {
        // ok: rust-tls-verification-disabled
        let c = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
        drop(c);
    }
}

mod upstream {
    fn r6_module_client() -> reqwest::Client {
        // ruleid: rust-tls-verification-disabled
        reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap()
    }
}
