// Annotated test file for rust-jwt-expiry-validation-disabled. Deliberately vulnerable: do not run.
use jsonwebtoken::{Algorithm, Validation};

fn validation() -> Validation {
    let mut v = Validation::new(Algorithm::HS256);
    // ruleid: rust-jwt-expiry-validation-disabled
    v.validate_exp = false;
    v
}

fn literal() -> Validation {
    // ruleid: rust-jwt-expiry-validation-disabled
    Validation { validate_exp: false, ..Validation::default() }
}

// ---- negatives ----

fn with_leeway() -> Validation {
    let mut v = Validation::new(Algorithm::HS256);
    // ok: rust-jwt-expiry-validation-disabled
    v.leeway = 30;
    // ok: rust-jwt-expiry-validation-disabled
    v.validate_exp = true;
    // ok: rust-jwt-expiry-validation-disabled
    v.validate_nbf = false;
    v
}

fn literal_later_field() -> jsonwebtoken::Validation {
    // ruleid: rust-jwt-expiry-validation-disabled
    jsonwebtoken::Validation { leeway: 0, validate_exp: false, ..Default::default() }
}

fn configured(cfg: &Config) -> Validation {
    let mut v = Validation::default();
    // ok: rust-jwt-expiry-validation-disabled
    v.validate_exp = cfg.check_expiry;
    v
}

fn other_struct(s: &mut Session) {
    // ok: rust-jwt-expiry-validation-disabled
    s.validate_expiry = false;
}
