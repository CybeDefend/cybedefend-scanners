// Annotated test file for rust-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
use hmac::{Hmac, Mac};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use sha2::Sha256;

fn sign(claims: &Claims) -> String {
    // ruleid: rust-jwt-hardcoded-secret
    encode(&Header::default(), claims, &EncodingKey::from_secret(b"my-super-secret")).unwrap()
}

fn verify(token: &str) {
    // ruleid: rust-jwt-hardcoded-secret
    let key = DecodingKey::from_secret("change me".as_bytes());
    let data = decode::<Claims>(token, &key, &Validation::default());
}

fn qualified() {
    // ruleid: rust-jwt-hardcoded-secret
    let k = jsonwebtoken::EncodingKey::from_secret("secret".as_ref());
    // ruleid: rust-jwt-hardcoded-secret
    let z = EncodingKey::from_secret(&[0u8; 32]);
    // ruleid: rust-jwt-hardcoded-secret
    let b = DecodingKey::from_base64_secret("c2VjcmV0").unwrap();
}

fn jwt_simple() {
    // ruleid: rust-jwt-hardcoded-secret
    let key = jwt_simple::prelude::HS256Key::from_bytes(b"0123456789abcdef");
}

fn hmac_key() {
    // ruleid: rust-jwt-hardcoded-secret
    let mac: Hmac<Sha256> = Hmac::<Sha256>::new_from_slice(b"some-secret").unwrap();
}

// ---- negatives ----

fn from_env() {
    let secret = std::env::var("JWT_SECRET").unwrap();
    // ok: rust-jwt-hardcoded-secret
    let key = EncodingKey::from_secret(secret.as_bytes());
}

fn from_config(cfg: &Config) {
    // ok: rust-jwt-hardcoded-secret
    let key = DecodingKey::from_secret(cfg.jwt_secret.as_ref());
    // ok: rust-jwt-hardcoded-secret
    let pem = EncodingKey::from_rsa_pem(include_bytes!("../keys/private.pem")).unwrap();
}

fn hmac_from_secret(secret: &[u8]) {
    // ok: rust-jwt-hardcoded-secret
    let mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
}

// ---- Adversarial cases ----

fn r5_literal(claims: &Claims) -> String {
    // ruleid: rust-jwt-hardcoded-secret
    encode(&Header::default(), claims, &EncodingKey::from_secret(b"super-secret")).unwrap()
}

fn r5_env(claims: &Claims) -> String {
    let secret = std::env::var("JWT_SECRET").unwrap();
    // ok: rust-jwt-hardcoded-secret
    encode(&Header::default(), claims, &EncodingKey::from_secret(secret.as_bytes())).unwrap()
}

fn r5_config(claims: &Claims, cfg: &Config) -> String {
    // ok: rust-jwt-hardcoded-secret
    encode(&Header::default(), claims, &EncodingKey::from_secret(cfg.jwt_secret.as_ref())).unwrap()
}

// --- A unit-test module is not shipped ---

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn r6_test_key() {
        // ok: rust-jwt-hardcoded-secret
        let key = DecodingKey::from_secret(b"secret");
        assert!(decode::<Claims>("x", &key, &Validation::default()).is_err());
    }
}

mod handlers {
    fn r6_module_key() -> DecodingKey {
        // ruleid: rust-jwt-hardcoded-secret
        DecodingKey::from_secret(b"secret")
    }
}
