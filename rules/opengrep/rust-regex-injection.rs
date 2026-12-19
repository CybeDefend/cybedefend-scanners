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

// ---- format! and write! ----

async fn fmt_inline(Query(s): Query<Search>) -> String {
    let term = s.term;
    // ruleid: rust-regex-injection
    let re = Regex::new(&format!("(?i)^{term}$")).unwrap();
    String::new()
}

async fn fmt_method_arg(Json(s): Json<Search>) -> String {
    let p = format!("^{}", s.pattern.trim());
    // ruleid: rust-regex-injection
    let re = Regex::new(&p).unwrap();
    String::new()
}

async fn fmt_named(Query(s): Query<Search>) -> String {
    // ruleid: rust-regex-injection
    let re = RegexBuilder::new(&format!(r"\b{w}\b", w = s.term)).build().unwrap();
    String::new()
}

// ---- other sources ----

// gRPC (tonic)
#[tonic::async_trait]
impl Finder for FinderService {
    async fn find(&self, request: Request<FindRequest>) -> Result<Response<FindReply>, Status> {
        let req = request.into_inner();
        // ruleid: rust-regex-injection
        let re = Regex::new(&req.pattern).map_err(|e| Status::invalid_argument(e.to_string()))?;
        Ok(Response::new(FindReply::default()))
    }
}

// AWS Lambda behind API Gateway (lambda_http)
async fn lambda_filter(event: lambda_http::Request) -> Result<Response<Body>, Error> {
    let pattern = event.query_string_parameters().first("q").unwrap_or_default().to_string();
    // ruleid: rust-regex-injection
    let re = Regex::new(&pattern)?;
    Ok(Response::new(Body::Empty))
}

// WebSocket (tokio-tungstenite)
async fn ws_filter(msg: tungstenite::Message) {
    let text = msg.to_text().unwrap();
    // ruleid: rust-regex-injection
    let re = Regex::new(text).unwrap();
}

// Tauri command
#[tauri::command]
fn search_notes(query: String, app: tauri::AppHandle) -> Vec<String> {
    // ruleid: rust-regex-injection
    let re = Regex::new(&query).unwrap();
    Vec::new()
}

#[command(rename_all = "snake_case")]
fn search_files(query_text: String) -> Vec<String> {
    let p = format!("(?i){query_text}");
    // ruleid: rust-regex-injection
    let re = Regex::new(&p).unwrap();
    Vec::new()
}

// AMQP (lapin)
async fn on_delivery(delivery: Delivery) {
    let rule = String::from_utf8(delivery.data.clone()).unwrap();
    // ruleid: rust-regex-injection
    let re = Regex::new(&rule).unwrap();
}

// ---- negatives ----

async fn fmt_inline_escaped(Query(s): Query<Search>) -> String {
    let term = regex::escape(&s.term);
    // ok: rust-regex-injection
    let re = Regex::new(&format!("(?i)^{term}$")).unwrap();
    String::new()
}

async fn fmt_escaped_call(Query(s): Query<Search>) -> String {
    // ok: rust-regex-injection
    let re = Regex::new(&format!("^{}$", regex::escape(s.term.trim()))).unwrap();
    String::new()
}

#[tauri::command]
fn count_matches(limit: usize, state: tauri::State<'_, AppState>) -> usize {
    // ok: rust-regex-injection
    let re = Regex::new(&state.pattern).unwrap();
    limit
}

// a gRPC client reading the payload of a reply it asked for
async fn client_side(result: Reply) {
    // ok: rust-regex-injection
    let re = Regex::new(result.payload()).unwrap();
}

// an HTTP body frame of a request this program sent
async fn body_frame(frame: Frame<Bytes>) {
    let data = frame.into_data().unwrap();
    // ok: rust-regex-injection
    let re = Regex::new(std::str::from_utf8(&data).unwrap()).unwrap();
}

// a value bound from an enum of the program that is not a socket message
async fn own_enum(cmd: Command) {
    match cmd {
        Command::Text(t) => {
            // ok: rust-regex-injection
            let re = Regex::new(&t).unwrap();
        }
        _ => {}
    }
}
