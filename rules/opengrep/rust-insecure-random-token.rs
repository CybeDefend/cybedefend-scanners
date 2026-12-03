// Annotated test file for rust-insecure-random-token. Deliberately vulnerable: do not run.
use rand::{distributions::Alphanumeric, rngs::OsRng, rngs::SmallRng, Rng, SeedableRng};

fn generate_api_token() -> String {
    // ruleid: rust-insecure-random-token
    (0..32).map(|_| fastrand::alphanumeric()).collect()
}

fn create_session_id() -> u64 {
    // ruleid: rust-insecure-random-token
    let mut rng = SmallRng::from_entropy();
    rng.gen()
}

fn signup(user: &User) {
    // ruleid: rust-insecure-random-token
    let reset_code = fastrand::u32(100_000..999_999);
    // ruleid: rust-insecure-random-token
    let salt: [u8; 16] = rand::rngs::StdRng::seed_from_u64(42).gen();
}

fn make_password() -> String {
    // ruleid: rust-insecure-random-token
    let mut rng = rand::rngs::StdRng::from_seed([0u8; 32]);
    (0..12).map(|_| rng.sample(Alphanumeric) as char).collect()
}

// ---- negatives ----

fn generate_token() -> String {
    // ok: rust-insecure-random-token
    rand::thread_rng().sample_iter(&Alphanumeric).take(32).map(char::from).collect()
}

fn session_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    // ok: rust-insecure-random-token
    OsRng.fill(&mut key);
    key
}

// non-secret randomness
fn jitter() -> u64 {
    // ok: rust-insecure-random-token
    fastrand::u64(0..500)
}

fn shuffle_cards(cards: &mut Vec<u8>) {
    // ok: rust-insecure-random-token
    let mut rng = SmallRng::seed_from_u64(7);
    cards.shuffle(&mut rng);
}

// ---- Adversarial cases ----

fn r5_session_token() -> String {
    // ruleid: rust-insecure-random-token
    let mut rng = SmallRng::seed_from_u64(42);
    let token: String = (0..32).map(|_| rng.sample(Alphanumeric) as char).collect();
    token
}

fn r5_os_token() -> String {
    let mut bytes = [0u8; 32];
    // ok: rust-insecure-random-token
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}
