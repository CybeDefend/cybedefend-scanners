// Annotated test file for rust-sql-injection. Deliberately vulnerable: do not run.
use actix_web::{get, web, HttpRequest, HttpResponse};
use axum::extract::{Json, Path, Query, State};
use diesel::sql_query;
use sqlx::{PgPool, QueryBuilder};
use std::collections::HashMap;

#[derive(Deserialize)]
struct Search {
    name: String,
    sort: String,
    id: i64,
}

// actix-web: query extractor, statement built with format!
async fn actix_search(pool: web::Data<PgPool>, q: web::Query<Search>) -> HttpResponse {
    let sql = format!("SELECT * FROM users WHERE name = '{}'", q.name);
    // ruleid: rust-sql-injection
    let rows = sqlx::query(&sql).fetch_all(pool.get_ref()).await;
    HttpResponse::Ok().finish()
}

// actix-web: path extractor with a tuple, inline format! in the call
async fn actix_path(pool: web::Data<PgPool>, path: web::Path<(String, u32)>) -> HttpResponse {
    let (table, _page) = path.into_inner();
    // ruleid: rust-sql-injection
    sqlx::query_as::<_, User>(&format!("SELECT * FROM {}", table))
        .fetch_all(pool.get_ref())
        .await;
    HttpResponse::Ok().finish()
}

// axum: destructured Json body, string concatenation
async fn axum_login(State(pool): State<PgPool>, Json(body): Json<Search>) -> String {
    let sql = "SELECT id FROM users WHERE name = '".to_string() + &body.name + "'";
    // ruleid: rust-sql-injection
    sqlx::query_scalar::<_, i64>(&sql).fetch_one(&pool).await;
    String::new()
}

// axum: HashMap query, pushed into a String
async fn axum_order(State(pool): State<PgPool>, Query(params): Query<HashMap<String, String>>) -> String {
    let sort = params.get("sort").cloned().unwrap_or_default();
    let mut sql = String::from("SELECT * FROM items ORDER BY ");
    sql.push_str(&sort);
    // ruleid: rust-sql-injection
    sqlx::raw_sql(&sql).execute(&pool).await;
    String::new()
}

// Executor methods given a string directly
async fn axum_executor(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    let sql = format!("DELETE FROM sessions WHERE owner = '{}'", name);
    // ruleid: rust-sql-injection
    pool.execute(sql.as_str()).await;
    // ruleid: rust-sql-injection
    let mut conn = pool.acquire().await.unwrap(); conn.fetch_all(&*sql).await;
    String::new()
}

// QueryBuilder: push() writes raw SQL, push_bind() binds
async fn builder(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    let mut qb = QueryBuilder::new("SELECT * FROM users WHERE name = ");
    // ok: rust-sql-injection
    qb.push_bind(s.name.clone());
    // ruleid: rust-sql-injection
    qb.push(&s.sort);
    String::new()
}

// Diesel raw SQL
async fn diesel_raw(Form(f): Form<Search>) -> String {
    let stmt = format!("UPDATE users SET name = '{}' WHERE id = 1", f.name);
    // ruleid: rust-sql-injection
    sql_query(stmt).execute(&mut conn);
    // ruleid: rust-sql-injection
    diesel::sql_query(format!("SELECT * FROM t WHERE a = '{}'", f.sort)).load::<Row>(&mut conn);
    // ok: rust-sql-injection
    diesel::sql_query("SELECT * FROM t WHERE a = $1").bind::<Text, _>(&f.name).load::<Row>(&mut conn);
    String::new()
}

// rusqlite and tokio-postgres
#[get("/legacy/{name}")]
async fn legacy(req: HttpRequest, db: web::Data<Db>) -> HttpResponse {
    let name = req.match_info().get("name").unwrap_or("").to_string();
    let sql = format!("SELECT * FROM users WHERE name = '{}'", name);
    let conn = db.sqlite();
    // ruleid: rust-sql-injection
    conn.execute(&sql, []).unwrap();
    // ruleid: rust-sql-injection
    conn.query_row(&sql, [], |r| r.get::<_, i64>(0)).unwrap();
    // ok: rust-sql-injection
    conn.execute("DELETE FROM users WHERE name = ?1", params![name]).unwrap();
    let client = db.pg();
    // ruleid: rust-sql-injection
    client.simple_query(&sql).await;
    // ruleid: rust-sql-injection
    client.batch_execute(&format!("DROP TABLE {}", name)).await;
    // ok: rust-sql-injection
    client.query("SELECT * FROM users WHERE name = $1", &[&name]).await;
    HttpResponse::Ok().finish()
}

// Rocket route parameter
#[rocket::get("/user/<name>")]
async fn rocket_user(name: &str, db: &State<PgPool>) -> String {
    let sql = format!("SELECT * FROM users WHERE login = '{}'", name);
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_one(db.inner()).await;
    // ok: rust-sql-injection
    sqlx::query("SELECT * FROM users WHERE login = $1").bind(name).fetch_one(db.inner()).await;
    String::new()
}

// SeaORM raw statement
async fn sea(Query(s): Query<Search>, State(db): State<DatabaseConnection>) -> String {
    let sql = format!("SELECT * FROM post WHERE title LIKE '%{}%'", s.name);
    // ruleid: rust-sql-injection
    db.query_all(Statement::from_string(DbBackend::Postgres, sql)).await;
    String::new()
}

// ---- negatives ----

async fn bound(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    // ok: rust-sql-injection
    sqlx::query("SELECT * FROM users WHERE name = $1").bind(&s.name).fetch_all(&pool).await;
    // ok: rust-sql-injection
    sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1").bind(s.id).fetch_one(&pool).await;
    String::new()
}

// a numeric path parameter cannot carry SQL
async fn numeric(State(pool): State<PgPool>, Path(id): Path<i64>) -> String {
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM users WHERE id = {}", id)).fetch_one(&pool).await;
    String::new()
}

async fn uuid_path(State(pool): State<PgPool>, Path((org, id)): Path<(Uuid, i32)>) -> String {
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE org = '{}' AND id = {}", org, id)).fetch_one(&pool).await;
    String::new()
}

// parsed to an integer first
async fn parsed(State(pool): State<PgPool>, Query(p): Query<HashMap<String, String>>) -> String {
    let limit = p.get("limit").unwrap().parse::<i64>().unwrap_or(10);
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t LIMIT {}", limit)).fetch_all(&pool).await;
    let page: u32 = p.get("page").and_then(|v| v.parse().ok()).unwrap_or(0);
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t OFFSET {}", page)).fetch_all(&pool).await;
    String::new()
}

// pagination fields of a query struct are numbers
async fn paginate(State(pool): State<PgPool>, Query(p): Query<Pagination>) -> String {
    let sql = format!("SELECT * FROM posts LIMIT {} OFFSET {}", p.limit, p.offset);
    // ok: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

// allowlisted column chosen with a match
async fn sort_match(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    let column = match s.sort.as_str() {
        "name" => "name",
        "created" => "created_at",
        _ => "id",
    };
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM users ORDER BY {}", column)).fetch_all(&pool).await;
    String::new()
}

// allowlist check before use
async fn sort_allowlist(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    if !ALLOWED_COLUMNS.contains(&s.sort.as_str()) {
        return String::new();
    }
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM users ORDER BY {}", s.sort)).fetch_all(&pool).await;
    String::new()
}

// configuration, not the request
async fn from_config(State(state): State<AppState>, Query(s): Query<Search>) -> String {
    let sql = format!("SET search_path TO {}", state.config.schema);
    // ok: rust-sql-injection
    sqlx::query(&sql).execute(&state.pool).await;
    String::new()
}

// a helper function without request extractors
async fn helper(pool: &PgPool, table: &str) {
    // ok: rust-sql-injection
    sqlx::query(&format!("TRUNCATE {}", table)).execute(pool).await;
}

// an HTTP client's query string is not SQL
async fn http_client(Query(s): Query<Search>, State(client): State<reqwest::Client>) -> String {
    // ok: rust-sql-injection
    client.get("https://api.example.com/search").query(&[("q", &s.name)]).send().await;
    String::new()
}

// a request-scoped value that is not request input
async fn app_data(req: HttpRequest) -> HttpResponse {
    let pool = req.app_data::<web::Data<PgPool>>().unwrap();
    // ok: rust-sql-injection
    sqlx::query("SELECT 1").execute(pool.get_ref()).await;
    HttpResponse::Ok().finish()
}

// Known limit: format! arguments that call a method, and inline captured
// identifiers, are opaque to the analysis.
async fn opaque_macro(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    // todoruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", s.name.trim())).fetch_all(&pool).await;
    let name = &s.name;
    // todoruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{name}'")).fetch_all(&pool).await;
    String::new()
}

// ---- Adversarial cases ----

// actix-web: form body, rusqlite connection held in app state
async fn r5_rusqlite(state: web::Data<AppState>, form: web::Form<Search>) -> HttpResponse {
    let conn = state.db.lock().unwrap();
    let sql = format!("SELECT id FROM users WHERE name = '{}'", form.name);
    // ruleid: rust-sql-injection
    let mut stmt = conn.prepare(&sql).unwrap();
    // ok: rust-sql-injection
    conn.execute("INSERT INTO log (who) VALUES (?1)", [&form.name]).unwrap();
    HttpResponse::Ok().finish()
}

// axum: raw request headers reach an ORDER BY clause
async fn r5_header(State(pool): State<PgPool>, headers: HeaderMap) -> String {
    let sort = headers.get("x-sort").and_then(|v| v.to_str().ok()).unwrap_or("id");
    let sql = ["SELECT * FROM items ORDER BY ", sort].concat();
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

// axum: the sort column is matched against fixed arms
async fn r5_match_allow(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    let column = match s.sort.as_str() {
        "name" => "name",
        "date" => "created_at",
        _ => "id",
    };
    let sql = format!("SELECT * FROM items ORDER BY {}", column);
    // ok: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

// axum: allowlist held in a constant slice
async fn r5_slice_allow(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    if !ALLOWED_SORT.contains(&s.sort.as_str()) {
        return String::new();
    }
    let sql = format!("SELECT * FROM items ORDER BY {}", s.sort);
    // ok: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

// axum: join over request values
async fn r5_join(State(pool): State<PgPool>, Json(ids): Json<Vec<String>>) -> String {
    let list = ids.join(",");
    let sql = format!("DELETE FROM items WHERE id IN ({})", list);
    // ruleid: rust-sql-injection
    sqlx::query(&sql).execute(&pool).await;
    String::new()
}

// axum: numeric ids joined into the statement cannot carry SQL
async fn r5_join_numbers(State(pool): State<PgPool>, Json(ids): Json<Vec<i64>>) -> String {
    let list = ids.iter().map(|i| i.to_string()).collect::<Vec<_>>().join(",");
    let sql = format!("DELETE FROM items WHERE id IN ({})", list);
    // ok: rust-sql-injection
    sqlx::query(&sql).execute(&pool).await;
    String::new()
}

// rocket: form guard with tokio-postgres
#[post("/find", data = "<input>")]
async fn r5_rocket_form(client: &State<Client>, input: Form<Search>) -> String {
    let sql = format!("SELECT * FROM users WHERE name = '{}'", input.name);
    // ruleid: rust-sql-injection
    client.query(&sql, &[]).await;
    // ok: rust-sql-injection
    client.query("SELECT * FROM users WHERE name = $1", &[&input.name]).await;
    String::new()
}

// sea-orm raw statement
async fn r5_sea_orm(State(db): State<DatabaseConnection>, Path(table): Path<String>) -> String {
    let sql = format!("SELECT count(*) FROM {}", table);
    // ruleid: rust-sql-injection
    db.query_one(Statement::from_string(DbBackend::Postgres, sql)).await;
    String::new()
}

// --- Flows across functions (inter-procedural analysis) ---

// the finding is reported in the helper, where the value is used
async fn flow_via_helper(Query(q): Query<Search>) -> String {
    flow_run(&q.name);
    String::new()
}

fn flow_run(v: &str) {
    // ruleid: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", v));
}

async fn flow_via_method(Query(q): Query<Search>) -> String {
    let store = FlowStore::new();
    store.run(&q.name);
    String::new()
}

struct FlowStore;

impl FlowStore {
    fn new() -> FlowStore {
        FlowStore
    }

    fn run(&self, v: &str) {
        // ruleid: rust-sql-injection
        let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", v));
    }
}

async fn flow_built_by_helper(Query(q): Query<Search>) -> String {
    let built = flow_decorate(&q.name);
    // ruleid: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", built));
    String::new()
}

fn flow_decorate(v: &str) -> String {
    format!("{}-suffix", v)
}

async fn flow_constant_from_helper(Query(q): Query<Search>) -> String {
    let fixed = flow_fixed(&q.name);
    // ok: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", fixed));
    String::new()
}

fn flow_fixed(_v: &str) -> String {
    "fixed".to_string()
}

async fn flow_number_from_helper(Query(q): Query<Search>) -> String {
    let n = flow_number_of(&q.name);
    // ok: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", n));
    String::new()
}

fn flow_number_of(v: &str) -> u32 {
    v.parse::<u32>().unwrap_or(0)
}

fn flow_never_called_with_request_data(v: &str) {
    // ok: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", v));
}
