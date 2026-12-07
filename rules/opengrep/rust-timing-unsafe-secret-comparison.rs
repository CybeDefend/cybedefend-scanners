// Annotated test file for rust-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

type HmacSha256 = Hmac<Sha256>;

fn github(headers: &HeaderMap, body: &[u8], secret: &[u8]) -> bool {
    let signature = headers.get("X-Hub-Signature-256").and_then(|v| v.to_str().ok()).unwrap_or_default();
    let mut mac = HmacSha256::new_from_slice(secret).unwrap();
    mac.update(body);
    let expected = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
    // ruleid: rust-timing-unsafe-secret-comparison
    signature == expected
}

fn raw(mac: HmacSha256, provided: &[u8]) -> bool {
    // ruleid: rust-timing-unsafe-secret-comparison
    mac.finalize().into_bytes().as_slice() == provided
}

fn api_key(headers: &HeaderMap, config: &Config) -> bool {
    let key = headers.get("x-api-key").and_then(|v| v.to_str().ok()).unwrap_or("");
    // ruleid: rust-timing-unsafe-secret-comparison
    key != config.api_key
}

fn reset(user: &User, token: &str) -> bool {
    // ruleid: rust-timing-unsafe-secret-comparison
    user.reset_token == token
}

// --- safe shapes ---

fn safe(mac: HmacSha256, tag: &[u8], api_key: &[u8], provided: &[u8]) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    let valid = mac.verify_slice(tag).is_ok();
    // ok: rust-timing-unsafe-secret-comparison
    valid && bool::from(api_key.ct_eq(provided))
}

fn metadata(token: &str, token_type: &str, signature: &[u8]) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    if token == "" {
        return false;
    }
    // ok: rust-timing-unsafe-secret-comparison
    if token_type == "Bearer" {
        return true;
    }
    // ok: rust-timing-unsafe-secret-comparison
    signature.len() == 64
}

fn checksum(digest: &[u8], expected_digest: &[u8]) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    digest == expected_digest
}

fn changed(old_token: &str, access_token: &str) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    access_token != old_token
}

// ---- Adversarial cases ----

fn r5_api_key(provided: &str, cfg: &Config) -> bool {
    // ruleid: rust-timing-unsafe-secret-comparison
    provided == cfg.api_key
}

fn r5_constant_time(provided: &str, cfg: &Config) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    provided.as_bytes().ct_eq(cfg.api_key.as_bytes()).into()
}

fn r5_presence(token: &str) -> bool {
    // ok: rust-timing-unsafe-secret-comparison
    token.is_empty()
}
