// Annotated test file for rust-weak-crypto-key-size. Deliberately vulnerable: do not run.
use openssl::rsa::Rsa;
use rsa::RsaPrivateKey;

fn rsa_crate() {
    let mut rng = rand::thread_rng();
    // ruleid: rust-weak-crypto-key-size
    let key = RsaPrivateKey::new(&mut rng, 1024).unwrap();
}

fn openssl_rsa() {
    // ruleid: rust-weak-crypto-key-size
    let key = Rsa::generate(512).unwrap();
    // ruleid: rust-weak-crypto-key-size
    let dsa = openssl::dsa::Dsa::generate(1024).unwrap();
}

// ---- negatives ----

fn strong() {
    let mut rng = rand::thread_rng();
    // ok: rust-weak-crypto-key-size
    let key = RsaPrivateKey::new(&mut rng, 2048).unwrap();
    // ok: rust-weak-crypto-key-size
    let key2 = Rsa::generate(4096).unwrap();
}

fn configured(bits: usize) {
    let mut rng = rand::thread_rng();
    // ok: rust-weak-crypto-key-size
    let key = RsaPrivateKey::new(&mut rng, bits).unwrap();
}

fn other_generate() {
    // ok: rust-weak-crypto-key-size
    let id = Snowflake::generate(1024);
}
