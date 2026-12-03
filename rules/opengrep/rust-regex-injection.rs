// Annotated test file for rust-regex-injection. Deliberately vulnerable: do not run.
use actix_web::{web, HttpResponse};
use axum::extract::{Json, Query};
use regex::{Regex, RegexBuilder};

#[derive(Deserialize)]
struct Search {
    pattern: String,
    term: String,
}

async fn grep(Query(s): Query<Search>) -> String {
    // ruleid: rust-regex-injection
    let re = Regex::new(&s.pattern).unwrap();
    String::new()
}

async fn grep_fancy(Json(s): Json<Search>) -> String {
    let p = format!("^{}$", s.pattern);
    // ruleid: rust-regex-injection
    let re = fancy_regex::Regex::new(&p).unwrap();
    String::new()
}

async fn builder(q: web::Query<Search>) -> HttpResponse {
    // ruleid: rust-regex-injection
    let re = RegexBuilder::new(&q.pattern).case_insensitive(true).build().unwrap();
    HttpResponse::Ok().finish()
}

// ---- negatives ----

async fn escaped(Query(s): Query<Search>) -> String {
    let p = format!("(?i){}", regex::escape(&s.term));
    // ok: rust-regex-injection
    let re = Regex::new(&p).unwrap();
    String::new()
}

async fn constant(Query(s): Query<Search>) -> String {
    // ok: rust-regex-injection
    let re = Regex::new(r"^[a-z0-9_]+$").unwrap();
    let ok = re.is_match(&s.term);
    String::new()
}

fn from_config(cfg: &Config) {
    // ok: rust-regex-injection
    let re = Regex::new(&cfg.exclude_pattern).unwrap();
}

#[rocket::get("/filter?<expr>")]
fn rocket_filter(expr: &str) -> String {
    // ruleid: rust-regex-injection
    let re = regex::Regex::new(expr).unwrap();
    String::new()
}

async fn set_from_query(Query(s): Query<Search>) -> String {
    let mut patterns = vec!["^admin$".to_string()];
    patterns.push(s.pattern.clone());
    // ruleid: rust-regex-injection
    let set = regex::RegexSet::new(&patterns).unwrap();
    String::new()
}

async fn escaped_fancy(Query(s): Query<Search>) -> String {
    // ok: rust-regex-injection
    let re = fancy_regex::Regex::new(&fancy_regex::escape(&s.term)).unwrap();
    String::new()
}

async fn allowlisted(Query(s): Query<Search>) -> String {
    if !KNOWN_PATTERNS.contains(&s.pattern.as_str()) {
        return String::new();
    }
    // ok: rust-regex-injection
    let re = Regex::new(&s.pattern).unwrap();
    String::new()
}

// ---- Adversarial cases ----

async fn r5_search(Query(q): Query<Search>) -> String {
    // ruleid: rust-regex-injection
    let re = Regex::new(&q.pattern).unwrap();
    re.is_match("text").to_string()
}

async fn r5_escaped(Query(q): Query<Search>) -> String {
    // ok: rust-regex-injection
    let re = Regex::new(&regex::escape(&q.pattern)).unwrap();
    re.is_match("text").to_string()
}
