// Annotated test file for rust-insecure-cipher-algorithm. Deliberately vulnerable: do not run.
use openssl::symm::{encrypt, Cipher};

fn des(key: &[u8]) {
    // ruleid: rust-insecure-cipher-algorithm
    let cipher = des::Des::new_from_slice(key).unwrap();
    // ruleid: rust-insecure-cipher-algorithm
    let tdes = TdesEde3::new_from_slice(key).unwrap();
}

fn rc4(key: &[u8]) {
    // ruleid: rust-insecure-cipher-algorithm
    let mut rc = Rc4::new(key.into());
}

fn ecb_mode(key: &[u8; 16]) {
    // ruleid: rust-insecure-cipher-algorithm
    let enc = ecb::Encryptor::<aes::Aes128>::new(key.into());
}

fn openssl_ciphers(key: &[u8], data: &[u8]) {
    // ruleid: rust-insecure-cipher-algorithm
    let out = encrypt(Cipher::aes_128_ecb(), key, None, data).unwrap();
    // ruleid: rust-insecure-cipher-algorithm
    let out2 = encrypt(Cipher::des_ede3_cbc(), key, Some(&[0u8; 8]), data).unwrap();
    // ruleid: rust-insecure-cipher-algorithm
    let out3 = encrypt(openssl::symm::Cipher::rc4(), key, None, data).unwrap();
}

// ---- negatives ----

fn gcm(key: &[u8], data: &[u8], iv: &[u8]) {
    // ok: rust-insecure-cipher-algorithm
    let out = openssl::symm::encrypt_aead(Cipher::aes_256_gcm(), key, Some(iv), &[], data, &mut [0u8; 16]).unwrap();
    // ok: rust-insecure-cipher-algorithm
    let c = Aes256Gcm::new_from_slice(key).unwrap();
    // ok: rust-insecure-cipher-algorithm
    let cbc = cbc::Encryptor::<aes::Aes256>::new(key.into(), iv.into());
}

fn unrelated() {
    // ok: rust-insecure-cipher-algorithm
    let d = Description::new("des");
}
