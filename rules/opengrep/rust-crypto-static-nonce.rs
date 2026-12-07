// Annotated test file for rust-crypto-static-nonce. Deliberately vulnerable: do not run.
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};

fn seal(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(key).unwrap();
    // ruleid: rust-crypto-static-nonce
    let nonce = Nonce::from_slice(b"unique nonce");
    cipher.encrypt(nonce, msg).unwrap()
}

fn zero_nonce(cipher: &Aes256Gcm, msg: &[u8]) {
    // ruleid: rust-crypto-static-nonce
    let nonce = Nonce::from_slice(&[0u8; 12]);
    // ruleid: rust-crypto-static-nonce
    cipher.encrypt(&Nonce::default(), msg).unwrap();
}

fn chacha(msg: &[u8]) {
    // ruleid: rust-crypto-static-nonce
    let n = chacha20poly1305::XNonce::from_slice(b"extra long unique nonce!");
}

fn ring_nonce() {
    // ruleid: rust-crypto-static-nonce
    let n = ring::aead::Nonce::assume_unique_for_key([0u8; 12]);
}

fn openssl_iv(key: &[u8], data: &[u8]) {
    // ruleid: rust-crypto-static-nonce
    let out = openssl::symm::encrypt(Cipher::aes_256_cbc(), key, Some(b"0123456789abcdef"), data).unwrap();
}

fn cbc_iv(key: &[u8; 32], data: &mut [u8]) {
    // ruleid: rust-crypto-static-nonce
    let enc = cbc::Encryptor::<aes::Aes256>::new(key.into(), &[0u8; 16].into());
}

// ---- negatives ----

fn random_nonce(cipher: &Aes256Gcm, msg: &[u8]) {
    // ok: rust-crypto-static-nonce
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    // ok: rust-crypto-static-nonce
    cipher.encrypt(&nonce, msg).unwrap();
}

fn stored_nonce(blob: &[u8]) {
    // ok: rust-crypto-static-nonce
    let nonce = Nonce::from_slice(&blob[..12]);
}

fn openssl_random_iv(key: &[u8], data: &[u8], iv: &[u8]) {
    // ok: rust-crypto-static-nonce
    let out = openssl::symm::encrypt(Cipher::aes_256_cbc(), key, Some(iv), data).unwrap();
}
