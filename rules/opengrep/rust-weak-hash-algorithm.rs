// Annotated test file for rust-weak-hash-algorithm. Deliberately vulnerable: do not run.
use sha1::{Digest, Sha1};

fn etag(body: &[u8]) -> String {
    // ruleid: rust-weak-hash-algorithm
    let digest = md5::compute(body);
    format!("{:x}", digest)
}

fn fingerprint(data: &[u8]) -> Vec<u8> {
    // ruleid: rust-weak-hash-algorithm
    let mut h = Sha1::new();
    h.update(data);
    h.finalize().to_vec()
}

fn openssl_md5() {
    // ruleid: rust-weak-hash-algorithm
    let d = openssl::hash::hash(MessageDigest::md5(), b"x").unwrap();
}

fn ring_sha1(data: &[u8]) {
    // ruleid: rust-weak-hash-algorithm
    let d = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
}

// ---- negatives ----

fn sha256(data: &[u8]) -> Vec<u8> {
    // ok: rust-weak-hash-algorithm
    sha2::Sha256::digest(data).to_vec()
}

fn blake(data: &[u8]) {
    // ok: rust-weak-hash-algorithm
    let h = blake3::hash(data);
    // ok: rust-weak-hash-algorithm
    let d = openssl::hash::hash(MessageDigest::sha256(), data).unwrap();
}

// ---- Adversarial cases ----

fn r5_md5_digest(data: &[u8]) -> String {
    // Known limit: a call written inside the arguments of a macro is opaque to the engine.
    // todoruleid: rust-weak-hash-algorithm
    format!("{:x}", md5::compute(data))
}

fn r5_sha256(data: &[u8]) -> Vec<u8> {
    // ok: rust-weak-hash-algorithm
    Sha256::digest(data).to_vec()
}
