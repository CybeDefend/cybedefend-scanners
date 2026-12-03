// Annotated test file for rust-jwt-verification-disabled. Deliberately vulnerable: do not run.
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};

fn claims(token: &str) -> Claims {
    let mut validation = Validation::new(Algorithm::HS256);
    // ruleid: rust-jwt-verification-disabled
    validation.insecure_disable_signature_validation();
    decode::<Claims>(token, &DecodingKey::from_secret(&[]), &validation).unwrap().claims
}

fn legacy(token: &str) -> Claims {
    // ruleid: rust-jwt-verification-disabled
    jsonwebtoken::dangerous_insecure_decode::<Claims>(token).unwrap().claims
}

fn legacy_unqualified(token: &str) -> Claims {
    // ruleid: rust-jwt-verification-disabled
    let data = dangerous_insecure_decode::<Claims>(token).unwrap();
    data.claims
}

fn v10(token: &str) {
    // ruleid: rust-jwt-verification-disabled
    let data = jsonwebtoken::dangerous::insecure_decode::<Claims>(token);
}

// ---- negatives ----

fn verified(token: &str, key: &DecodingKey) -> Claims {
    let validation = Validation::new(Algorithm::RS256);
    // ok: rust-jwt-verification-disabled
    decode::<Claims>(token, key, &validation).unwrap().claims
}

fn header_only(token: &str) {
    // ok: rust-jwt-verification-disabled
    let kid = decode_header(token).unwrap().kid;
}

fn other_type(v: &mut Settings) {
    // ok: rust-jwt-verification-disabled
    v.validate_signature = true;
}

// ---- Adversarial cases ----

fn r5_insecure(token: &str) -> Claims {
    let mut validation = Validation::new(Algorithm::HS256);
    // ruleid: rust-jwt-verification-disabled
    validation.insecure_disable_signature_validation();
    decode::<Claims>(token, &DecodingKey::from_secret(&[]), &validation).unwrap().claims
}

fn r5_verified(token: &str, key: &DecodingKey) -> Claims {
    let validation = Validation::new(Algorithm::RS256);
    // ok: rust-jwt-verification-disabled
    decode::<Claims>(token, key, &validation).unwrap().claims
}
