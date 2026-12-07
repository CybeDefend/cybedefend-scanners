// Annotated test file for rust-weak-password-hash. Deliberately vulnerable: do not run.
use sha2::{Digest, Sha256};

fn store_md5(password: &str) -> String {
    // ruleid: rust-weak-password-hash
    let digest = md5::compute(password.as_bytes());
    format!("{:x}", digest)
}

fn store_sha(user: &User) -> Vec<u8> {
    // ruleid: rust-weak-password-hash
    Sha256::digest(user.password.as_bytes()).to_vec()
}

fn store_hasher(new_password: &str) -> Vec<u8> {
    // The finding starts at the hasher that receives the password.
    // ruleid: rust-weak-password-hash
    let mut hasher = Sha256::new();
    hasher.update(b"pepper");
    hasher.update(new_password.as_bytes());
    hasher.finalize().to_vec()
}

fn ring_digest(pwd: &[u8]) {
    // ruleid: rust-weak-password-hash
    let d = ring::digest::digest(&ring::digest::SHA256, pwd);
}

fn low_cost(password: &str) {
    // ruleid: rust-weak-password-hash
    let h = bcrypt::hash(password, 4).unwrap();
}

fn low_iterations(password: &[u8], salt: &[u8]) {
    let mut key = [0u8; 32];
    // ruleid: rust-weak-password-hash
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, 1000, &mut key);
}

// ---- negatives ----

fn argon(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    // ok: rust-weak-password-hash
    Argon2::default().hash_password(password.as_bytes(), &salt).unwrap().to_string()
}

fn good_bcrypt(password: &str) {
    // ok: rust-weak-password-hash
    let h = bcrypt::hash(password, bcrypt::DEFAULT_COST).unwrap();
    // ok: rust-weak-password-hash
    let h2 = bcrypt::hash(password, 12).unwrap();
}

fn good_pbkdf2(password: &[u8], salt: &[u8]) {
    let mut key = [0u8; 32];
    // ok: rust-weak-password-hash
    pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, 600_000, &mut key);
}

fn hasher_for_body(body: &[u8]) -> Vec<u8> {
    // ok: rust-weak-password-hash
    let mut hasher = Sha256::new();
    hasher.update(body);
    hasher.finalize().to_vec()
}

fn checksum(body: &[u8]) -> Vec<u8> {
    // ok: rust-weak-password-hash
    Sha256::digest(body).to_vec()
}
