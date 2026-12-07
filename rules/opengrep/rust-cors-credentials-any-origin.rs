// Annotated test file for rust-cors-credentials-any-origin. Deliberately vulnerable: do not run.
use actix_cors::Cors;
use rocket_cors::{AllowedOrigins, CorsOptions};
use tower_http::cors::{AllowOrigin, Any, CorsLayer};

fn actix_permissive() -> Cors {
    // ruleid: rust-cors-credentials-any-origin
    Cors::permissive()
}

fn actix_any() -> Cors {
    // ruleid: rust-cors-credentials-any-origin
    Cors::default().allow_any_origin().allow_any_method().supports_credentials()
}

fn actix_fn() -> Cors {
    // ruleid: rust-cors-credentials-any-origin
    Cors::default().supports_credentials().allowed_origin_fn(|_origin, _req| true).max_age(3600)
}

fn tower_very() -> CorsLayer {
    // ruleid: rust-cors-credentials-any-origin
    CorsLayer::very_permissive()
}

fn tower_mirror() -> CorsLayer {
    // ruleid: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin(AllowOrigin::mirror_request()).allow_credentials(true)
}

fn rocket() -> CorsOptions {
    // ruleid: rust-cors-credentials-any-origin
    CorsOptions { allowed_origins: AllowedOrigins::all(), allow_credentials: true, ..Default::default() }
}

fn warp_cors() {
    // ruleid: rust-cors-credentials-any-origin
    let cors = warp::cors().allow_any_origin().allow_credentials(true);
}

// ---- negatives ----

fn actix_list() -> Cors {
    // ok: rust-cors-credentials-any-origin
    Cors::default().allowed_origin("https://app.example.com").supports_credentials()
}

fn actix_any_no_credentials() -> Cors {
    // ok: rust-cors-credentials-any-origin
    Cors::default().allow_any_origin().allow_any_method()
}

fn tower_any_public() -> CorsLayer {
    // ok: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin(Any).allow_methods(Any)
}

fn tower_list(origins: Vec<HeaderValue>) -> CorsLayer {
    // ok: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin(AllowOrigin::list(origins)).allow_credentials(true)
}

fn tower_permissive_public() -> CorsLayer {
    // ok: rust-cors-credentials-any-origin
    CorsLayer::permissive()
}

// development only
fn dev_cors(settings: &Settings) -> Cors {
    if settings.dev_mode {
        // ok: rust-cors-credentials-any-origin
        return Cors::permissive();
    }
    Cors::default()
}

// ---- Adversarial cases ----

fn r5_fixed_origin() -> CorsLayer {
    // ok: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin("https://app.example.com".parse::<HeaderValue>().unwrap()).allow_credentials(true)
}

fn r5_any_no_credentials() -> CorsLayer {
    // ok: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin(Any).allow_methods(Any)
}

fn r5_mirror() -> CorsLayer {
    // ruleid: rust-cors-credentials-any-origin
    CorsLayer::new().allow_origin(AllowOrigin::mirror_request()).allow_credentials(true)
}
