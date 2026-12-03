// Annotated test file for rust-hardcoded-cookie-key. Deliberately vulnerable: do not run.
use actix_session::{storage::CookieSessionStore, SessionMiddleware};
use actix_web::cookie::Key;

fn middleware() -> SessionMiddleware<CookieSessionStore> {
    // ruleid: rust-hardcoded-cookie-key
    let key = Key::from(b"0123456789012345678901234567890123456789012345678901234567890123");
    SessionMiddleware::new(CookieSessionStore::default(), key)
}

fn zero_key() {
    // ruleid: rust-hardcoded-cookie-key
    let key = Key::from(&[0; 64]);
    // ruleid: rust-hardcoded-cookie-key
    let derived = cookie::Key::derive_from("not so secret, but long enough to derive".as_bytes());
}

fn axum_state() {
    // ruleid: rust-hardcoded-cookie-key
    let key = axum_extra::extract::cookie::Key::from(&[7u8; 64]);
}

fn legacy_session() {
    // ruleid: rust-hardcoded-cookie-key
    let s = CookieSession::signed(&[0; 32]).secure(true);
}

// ---- negatives ----

fn generated() {
    // ok: rust-hardcoded-cookie-key
    let key = Key::generate();
}

fn from_env() {
    let secret = std::env::var("SESSION_KEY").unwrap();
    // ok: rust-hardcoded-cookie-key
    let key = Key::from(secret.as_bytes());
    let bytes = base64::decode(&secret).unwrap();
    // ok: rust-hardcoded-cookie-key
    let key2 = Key::try_from(bytes.as_slice()).unwrap();
}

fn other_key_type() {
    // ok: rust-hardcoded-cookie-key
    let k = CacheKey::from(b"users");
    // a 32-byte encryption key of another crate, passed by value
    // ok: rust-hardcoded-cookie-key
    let e = Key::from([0u8; 32]);
}

// ---- Adversarial cases ----

fn r5_env_key() -> Key {
    let secret = std::env::var("COOKIE_KEY").expect("COOKIE_KEY");
    // ok: rust-hardcoded-cookie-key
    Key::from(secret.as_bytes())
}

fn r5_generated() -> Key {
    // ok: rust-hardcoded-cookie-key
    Key::generate()
}

fn r5_literal() -> Key {
    // ruleid: rust-hardcoded-cookie-key
    Key::from(b"0123456789012345678901234567890123456789012345678901234567890123")
}
