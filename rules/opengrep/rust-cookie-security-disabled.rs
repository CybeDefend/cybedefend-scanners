// Annotated test file for rust-cookie-security-disabled. Deliberately vulnerable: do not run.
use actix_session::{storage::CookieSessionStore, SessionMiddleware};
use cookie::Cookie;

fn session_cookie(token: String) -> Cookie<'static> {
    // ruleid: rust-cookie-security-disabled
    Cookie::build(("session", token)).path("/").secure(false).build()
}

fn no_httponly(token: String) -> Cookie<'static> {
    // ruleid: rust-cookie-security-disabled
    let c = Cookie::build(("auth", token)).http_only(false).finish();
    c
}

fn middleware(key: Key) {
    // ruleid: rust-cookie-security-disabled
    let m = SessionMiddleware::builder(CookieSessionStore::default(), key).cookie_secure(false).build();
}

fn tower() {
    // ruleid: rust-cookie-security-disabled
    let layer = SessionManagerLayer::new(MemoryStore::default()).with_secure(false);
}

// ---- negatives ----

fn secure_cookie(token: String) -> Cookie<'static> {
    // ok: rust-cookie-security-disabled
    Cookie::build(("session", token)).secure(true).http_only(true).build()
}

fn from_setting(cfg: &Config, key: Key) {
    // ok: rust-cookie-security-disabled
    let m = SessionMiddleware::builder(CookieSessionStore::default(), key).cookie_secure(cfg.https).build();
}

fn tower_httponly() {
    // ruleid: rust-cookie-security-disabled
    let layer = SessionManagerLayer::new(MemoryStore::default()).with_http_only(false);
}

fn negated_setting(cfg: &Config) -> Cookie<'static> {
    // ok: rust-cookie-security-disabled
    Cookie::build(("theme", "dark")).secure(!cfg.insecure_cookies).build()
}

fn unrelated(conn: &mut Conn) {
    // ok: rust-cookie-security-disabled
    conn.set_nodelay(false);
}
