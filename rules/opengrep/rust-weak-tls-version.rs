// Annotated test file for rust-weak-tls-version. Deliberately vulnerable: do not run.
use native_tls::{Protocol, TlsConnector};
use openssl::ssl::{SslAcceptor, SslMethod, SslVersion};

fn openssl_min() {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    // ruleid: rust-weak-tls-version
    b.set_min_proto_version(Some(SslVersion::TLS1)).unwrap();
}

fn native() {
    // ruleid: rust-weak-tls-version
    let c = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv10)).build();
}

fn reqwest_min() {
    // ruleid: rust-weak-tls-version
    let c = reqwest::Client::builder().min_tls_version(reqwest::tls::Version::TLS_1_1).build();
}

fn old_profile() {
    // ruleid: rust-weak-tls-version
    let b = SslAcceptor::mozilla_old(SslMethod::tls()).unwrap();
}

// ---- negatives ----

fn modern() {
    let mut b = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    // ok: rust-weak-tls-version
    b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
    // ok: rust-weak-tls-version
    let c = reqwest::Client::builder().min_tls_version(reqwest::tls::Version::TLS_1_2).build();
    // ok: rust-weak-tls-version
    let n = TlsConnector::builder().min_protocol_version(Some(Protocol::Tlsv12)).build();
}

fn ssl3() {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    // ruleid: rust-weak-tls-version
    b.set_min_proto_version(Some(openssl::ssl::SslVersion::SSL3)).unwrap();
}

fn max_version_only() {
    let mut b = SslConnector::builder(SslMethod::tls()).unwrap();
    // ok: rust-weak-tls-version
    b.set_max_proto_version(Some(SslVersion::TLS1_3)).unwrap();
}
