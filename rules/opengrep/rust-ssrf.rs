// Annotated test file for rust-ssrf. Deliberately vulnerable: do not run.
use actix_web::{web, HttpRequest, HttpResponse};
use axum::extract::{Json, Query, State};
use reqwest::Client;
use url::Url;

#[derive(Deserialize)]
struct Fetch {
    url: String,
    id: String,
}

// actix-web: URL straight from the query string
async fn preview(q: web::Query<Fetch>) -> HttpResponse {
    // ruleid: rust-ssrf
    let body = reqwest::get(&q.url).await.unwrap().text().await.unwrap();
    HttpResponse::Ok().body(body)
}

// axum: client from state, URL from the JSON body
async fn webhook(State(state): State<AppState>, Json(f): Json<Fetch>) -> String {
    // ruleid: rust-ssrf
    state.http_client.post(&f.url).send().await.unwrap();
    String::new()
}

// parsed URL is still attacker-chosen
async fn parsed(Query(f): Query<Fetch>) -> String {
    let url = Url::parse(&f.url).unwrap();
    let client = Client::new();
    // ruleid: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

// builder chain and request()
async fn builder(Query(f): Query<Fetch>) -> String {
    let target = f.url.clone();
    // ruleid: rust-ssrf
    reqwest::Client::builder().build().unwrap().get(target.as_str()).send().await;
    let client = reqwest::Client::new();
    // ruleid: rust-ssrf
    client.request(reqwest::Method::GET, &target).send().await;
    String::new()
}

// ureq and blocking reqwest
async fn ureq_fetch(req: HttpRequest) -> HttpResponse {
    let target = req.headers().get("x-callback").unwrap().to_str().unwrap().to_string();
    // ruleid: rust-ssrf
    ureq::get(&target).call().unwrap();
    // ruleid: rust-ssrf
    reqwest::blocking::get(target).unwrap();
    HttpResponse::Ok().finish()
}

// host joined from the request
async fn host_join(Query(f): Query<Fetch>) -> String {
    let url = format!("http://{}/status", f.url);
    // ruleid: rust-ssrf
    reqwest::get(url).await.unwrap();
    String::new()
}

// Rocket route parameter
#[rocket::get("/proxy?<target>")]
async fn proxy(target: String) -> String {
    let client = reqwest::Client::new();
    // ruleid: rust-ssrf
    client.get(&target).send().await.unwrap().text().await.unwrap()
}

// ---- negatives ----

// fixed host, request value only in the path
async fn fixed_host(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    let url = format!("https://api.github.com/users/{}", f.id);
    // ok: rust-ssrf
    client.get(&url).send().await.unwrap();
    String::new()
}

// base URL from configuration, request value in the path
async fn config_base(Query(f): Query<Fetch>, State(state): State<AppState>) -> String {
    let url = format!("{}/v1/items/{}", state.config.api_base, f.id);
    // ok: rust-ssrf
    state.client.get(url).send().await.unwrap();
    String::new()
}

// relative path joined to a configured base URL
async fn config_join(Query(f): Query<Fetch>, State(settings): State<Settings>, State(client): State<Client>) -> String {
    let url = settings.proxy.api_base.join(&f.id).unwrap();
    // ok: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

async fn config_join_chain(Query(f): Query<Fetch>, State(settings): State<Settings>, State(client): State<Client>) -> String {
    let url = settings
        .proxy
        .api
        .join(&f.id)
        .unwrap();
    // ok: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

// joined to a URL that itself comes from the request
async fn request_join(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    let base = Url::parse(&f.url).unwrap();
    let url = base.join("/status").unwrap();
    // ruleid: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

// query parameters are encoded by the client
async fn query_params(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    // ok: rust-ssrf
    client.get("https://search.example.com/api").query(&[("q", &f.url)]).send().await.unwrap();
    String::new()
}

// host checked against an allowlist
async fn allowlisted(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    let url = Url::parse(&f.url).unwrap();
    if url.host_str() != Some("images.example.com") {
        return String::new();
    }
    // ok: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

async fn allowlist_set(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    if !ALLOWED_URLS.contains(&f.url.as_str()) {
        return String::new();
    }
    // ok: rust-ssrf
    client.get(&f.url).send().await.unwrap();
    String::new()
}

// checked by a validation function
async fn validated(Query(f): Query<Fetch>, State(client): State<Client>) -> String {
    let url = Url::parse(&f.url).unwrap();
    RemoteImage::validate(&mut pool, url.clone().into()).await.unwrap();
    // ok: rust-ssrf
    client.get(url).send().await.unwrap();
    String::new()
}

// URL read back from the database
async fn stored(Path(id): Path<String>, State(state): State<AppState>) -> String {
    let feed = Feed::read(&state.pool, &id).await.unwrap();
    // ok: rust-ssrf
    state.client.get(&feed.url).send().await.unwrap();
    let row = sqlx::query_as::<_, Feed>("SELECT * FROM feeds WHERE id = $1").bind(&id).fetch_one(&state.pool).await.unwrap();
    // ok: rust-ssrf
    state.client.get(&row.url).send().await.unwrap();
    String::new()
}

// a HashMap get() is not an HTTP call
async fn map_get(Query(f): Query<Fetch>, State(state): State<AppState>) -> String {
    // ok: rust-ssrf
    let v = state.cache.get(&f.url);
    String::new()
}

// helper without request input
async fn refresh(client: &Client, url: &str) {
    // ok: rust-ssrf
    client.get(url).send().await.unwrap();
}

// ---- Adversarial cases ----

async fn r5_builder(Query(q): Query<Fetch>) -> String {
    let client = reqwest::Client::builder().timeout(Duration::from_secs(5)).build().unwrap();
    // ruleid: rust-ssrf
    let resp = client.get(&q.url).send().await;
    String::new()
}

async fn r5_host_format(Query(q): Query<Fetch>) -> String {
    // The request chooses the host.
    // ruleid: rust-ssrf
    reqwest::get(format!("http://{}/health", q.host)).await;
    String::new()
}

async fn r5_fixed_host(Query(q): Query<Fetch>) -> String {
    // Only a path segment comes from the request.
    // ok: rust-ssrf
    reqwest::get(format!("https://api.example.com/users/{}", q.id)).await;
    String::new()
}

async fn r5_allowlist(Query(q): Query<Fetch>) -> String {
    let parsed = url::Url::parse(&q.url).unwrap();
    if !ALLOWED_HOSTS.contains(&parsed.host_str().unwrap_or("")) {
        return String::new();
    }
    // ok: rust-ssrf
    reqwest::get(parsed).await;
    String::new()
}

async fn r5_state_client(State(app): State<AppState>, Json(body): Json<Fetch>) -> String {
    // ruleid: rust-ssrf
    app.http_client.post(&body.url).json(&body).send().await;
    String::new()
}

// --- Flows across functions (inter-procedural analysis) ---

// the finding is reported in the helper, where the value is used
async fn flow_via_helper(Query(q): Query<Fetch>) -> String {
    flow_run(&q.url);
    String::new()
}

fn flow_run(v: &str) {
    // ruleid: rust-ssrf
    let _ = reqwest::blocking::get(format!("{}", v));
}

async fn flow_via_method(Query(q): Query<Fetch>) -> String {
    let store = FlowStore::new();
    store.run(&q.url);
    String::new()
}

struct FlowStore;

impl FlowStore {
    fn new() -> FlowStore {
        FlowStore
    }

    fn run(&self, v: &str) {
        // ruleid: rust-ssrf
        let _ = reqwest::blocking::get(format!("{}", v));
    }
}

async fn flow_built_by_helper(Query(q): Query<Fetch>) -> String {
    let built = flow_decorate(&q.url);
    // ruleid: rust-ssrf
    let _ = reqwest::blocking::get(format!("{}", built));
    String::new()
}

fn flow_decorate(v: &str) -> String {
    format!("{}-suffix", v)
}

async fn flow_constant_from_helper(Query(q): Query<Fetch>) -> String {
    let fixed = flow_fixed(&q.url);
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("{}", fixed));
    String::new()
}

fn flow_fixed(_v: &str) -> String {
    "fixed".to_string()
}

async fn flow_number_from_helper(Query(q): Query<Fetch>) -> String {
    let n = flow_number_of(&q.url);
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("{}", n));
    String::new()
}

fn flow_number_of(v: &str) -> u32 {
    v.parse::<u32>().unwrap_or(0)
}

fn flow_never_called_with_request_data(v: &str) {
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("{}", v));
}

// --- A value parsed into an enum of the program ---

#[derive(EnumString, Display)]
enum Backend {
    Images,
    Thumbnails,
}

async fn enum_backend(Query(q): Query<Fetch>) -> String {
    let backend = Backend::from_str(&q.url).unwrap_or(Backend::Images);
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("http://{}", backend));
    String::new()
}

async fn enum_backend_parse(Query(q): Query<Fetch>) -> String {
    let backend: Backend = q.url.parse::<Backend>().unwrap_or(Backend::Images);
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("http://{}", backend));
    String::new()
}

async fn enum_backend_from_helper(Query(q): Query<Fetch>) -> String {
    let backend = backend_of(q.url.clone());
    // ok: rust-ssrf
    let _ = reqwest::blocking::get(format!("http://{}", backend));
    String::new()
}

fn backend_of(v: String) -> Backend {
    Backend::from_str(&v).unwrap_or(Backend::Images)
}

async fn url_parsed(Query(q): Query<Fetch>) -> String {
    let target = Url::from_str(&q.url).unwrap();
    // ruleid: rust-ssrf
    let _ = reqwest::blocking::get(target);
    String::new()
}
