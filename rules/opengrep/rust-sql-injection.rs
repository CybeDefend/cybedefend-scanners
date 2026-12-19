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

// format! arguments that call a method, and inline captured identifiers.
async fn opaque_macro(State(pool): State<PgPool>, Query(s): Query<Search>) -> String {
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", s.name.trim())).fetch_all(&pool).await;
    let name = &s.name;
    // ruleid: rust-sql-injection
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

// ---- format!, write! and writeln! forms ----

async fn fmt_inline_param(State(pool): State<PgPool>, Path(name): Path<String>) -> String {
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{name}'")).fetch_all(&pool).await;
    String::new()
}

async fn fmt_named_argument(State(pool): State<PgPool>, q: Query<Search>) -> String {
    let sql = format!("SELECT * FROM t WHERE a = '{v}' ORDER BY {o}", v = q.name, o = q.sort);
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

async fn fmt_method_argument(State(pool): State<PgPool>, Json(body): Json<Search>) -> String {
    let sql = format!("SELECT * FROM t WHERE a = '{}' AND b = {}", body.name.to_lowercase(), 1);
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

async fn fmt_inline_let(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let sort = q.sort.clone();
    let sql = format!("SELECT * FROM t ORDER BY {sort:?}");
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    String::new()
}

async fn fmt_write_macro(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    use std::fmt::Write;
    let mut sql = String::from("SELECT * FROM t WHERE ");
    write!(sql, "a = '{}'", q.name).unwrap();
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    let sort = q.sort.clone();
    let mut tail = String::new();
    writeln!(&mut tail, "ORDER BY {sort}").unwrap();
    // ruleid: rust-sql-injection
    sqlx::query(&tail).fetch_all(&pool).await;
    String::new()
}

async fn fmt_in_list(State(pool): State<PgPool>, Json(ids): Json<Vec<String>>) -> String {
    let list = ids.iter().map(|i| format!("'{i}'")).collect::<Vec<_>>().join(",");
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE id IN ({})", list)).fetch_all(&pool).await;
    String::new()
}

async fn fmt_if_let(State(pool): State<PgPool>, Query(q): Query<HashMap<String, String>>) -> String {
    if let Some(col) = q.get("sort") {
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t ORDER BY {col}")).fetch_all(&pool).await;
    }
    String::new()
}

async fn fmt_other_names(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let name = q.name.clone();
    let user_name = "admin";
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{user_name}'")).fetch_all(&pool).await;
    let limit = 10u32;
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT id, name FROM t LIMIT {}", limit.max(1))).fetch_all(&pool).await;
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT name FROM t")).fetch_all(&pool).await;
    let n: i64 = name.parse().unwrap_or(0);
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t LIMIT {n}")).fetch_all(&pool).await;
    String::new()
}

async fn fmt_shadowed_param(State(pool): State<PgPool>, Path(id): Path<String>) -> String {
    let id = id.parse::<i64>().unwrap_or(0);
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE id = {id}")).fetch_all(&pool).await;
    String::new()
}

async fn string_building(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let mut sql = String::from("SELECT * FROM t WHERE a = '");
    sql += &q.name;
    // ruleid: rust-sql-injection
    sqlx::query(&sql).fetch_all(&pool).await;
    let joined = ["SELECT * FROM t WHERE a = '", q.name.as_str(), "'"].concat();
    // ruleid: rust-sql-injection
    sqlx::query(&joined).fetch_all(&pool).await;
    let owned = String::from(q.sort.as_str());
    // ruleid: rust-sql-injection
    sqlx::query(&(String::from("SELECT * FROM t ORDER BY ") + &owned)).fetch_all(&pool).await;
    String::new()
}

async fn fmt_param_after_macro(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let table = "users";
    // ok: rust-sql-injection
    sqlx::query_with(&format!("SELECT * FROM {}", table.trim()), q.bind_args()).fetch_all(&pool).await;
    String::new()
}

// ---- Other request sources ----

// tonic gRPC service method
#[tonic::async_trait]
impl Users for UserService {
    async fn find(&self, request: tonic::Request<FindRequest>) -> Result<tonic::Response<FindReply>, Status> {
        let req = request.into_inner();
        let sql = format!("SELECT * FROM users WHERE name = '{}'", req.name);
        // ruleid: rust-sql-injection
        self.client.query(&sql, &[]).await;
        Ok(tonic::Response::new(FindReply::default()))
    }

    async fn by_tenant(&self, request: Request<FindRequest>) -> Result<Response<FindReply>, Status> {
        let tenant = request.metadata().get("x-tenant").unwrap().to_str().unwrap().to_string();
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE tenant = '{tenant}'")).fetch_all(&self.pool).await;
        let name = &request.get_ref().name;
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", name)).fetch_all(&self.pool).await;
        Ok(Response::new(FindReply::default()))
    }
}

// AWS Lambda: lambda_http request and lambda_runtime event
async fn lambda_http_handler(event: lambda_http::Request) -> Result<Response<Body>, Error> {
    let name = event.query_string_parameters().first("name").unwrap_or_default().to_string();
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", name)).fetch_all(&POOL).await;
    Ok(Response::default())
}

async fn lambda_event_handler(event: LambdaEvent<serde_json::Value>) -> Result<(), Error> {
    let (payload, _ctx) = event.into_parts();
    let name = payload["name"].as_str().unwrap_or_default();
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{name}'")).fetch_all(&POOL).await;
    Ok(())
}

async fn lambda_main() -> Result<(), Error> {
    lambda_runtime::run(service_fn(|event: LambdaEvent<Search>| {
        // ruleid: rust-sql-injection
        let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", event.payload.name));
        ready(Ok::<(), Error>(()))
    }))
    .await
}

// Known limit: the body of an async block is not analysed.
async fn lambda_async_closure() -> Result<(), Error> {
    lambda_runtime::run(service_fn(|event: LambdaEvent<Search>| async move {
        // todoruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", event.payload.name)).fetch_all(&POOL).await;
        Ok::<(), Error>(())
    }))
    .await
}

// WebSocket messages: axum, tokio-tungstenite, actix-ws
async fn ws_upgrade(ws: WebSocketUpgrade, State(pool): State<PgPool>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| ws_session(socket, pool))
}

async fn ws_session(mut socket: WebSocket, pool: PgPool) {
    while let Some(Ok(msg)) = socket.recv().await {
        if let Message::Text(text) = msg {
            // ruleid: rust-sql-injection
            sqlx::query(&format!("SELECT * FROM t WHERE a = '{text}'")).fetch_all(&pool).await;
        }
    }
}

async fn ws_inline(ws: WebSocketUpgrade, State(pool): State<PgPool>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| ws_generic(socket, pool))
}

async fn ws_generic<S: Stream<Item = Result<Message, Error>> + Unpin>(mut socket: S, pool: PgPool) {
    if let Some(Ok(Message::Text(t))) = socket.next().await {
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", t.as_str())).fetch_all(&pool).await;
    }
}

async fn tungstenite_server(stream: TcpStream, pool: PgPool) {
    let ws = tokio_tungstenite::accept_async(stream).await.unwrap();
    let (_write, mut read) = ws.split();
    while let Some(Ok(m)) = read.next().await {
        let text = m.into_text().unwrap();
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", text)).fetch_all(&pool).await;
    }
}

async fn actix_ws_route(req: HttpRequest, body: web::Payload, pool: web::Data<PgPool>) -> Result<HttpResponse, Error> {
    let (res, _session, stream) = actix_ws::handle(&req, body)?;
    actix_web::rt::spawn(actix_ws_loop(stream, pool));
    Ok(res)
}

async fn actix_ws_loop(mut stream: actix_ws::MessageStream, pool: web::Data<PgPool>) {
    while let Some(Ok(msg)) = stream.recv().await {
        match msg {
            actix_ws::Message::Text(t) => {
                // ruleid: rust-sql-injection
                sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", t)).fetch_all(pool.get_ref()).await;
            }
            _ => {}
        }
    }
}

// Tauri commands: arguments come from the web view
#[tauri::command]
async fn tauri_search(name: String, state: tauri::State<'_, Db>) -> Result<(), String> {
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", name)).fetch_all(&state.pool).await;
    Ok(())
}

#[tauri::command(rename_all = "snake_case")]
async fn tauri_order(sort_by: String, state: tauri::State<'_, Db>) -> Result<(), String> {
    // ruleid: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t ORDER BY {sort_by}")).fetch_all(&state.pool).await;
    Ok(())
}

#[tauri::command]
async fn tauri_page(limit: u32, state: tauri::State<'_, Db>, app: tauri::AppHandle) -> Result<(), String> {
    // ok: rust-sql-injection
    sqlx::query(&format!("SELECT * FROM t LIMIT {}", limit)).fetch_all(&state.pool).await;
    Ok(())
}

fn not_a_command(name: String, pool: &PgPool) {
    // ok: rust-sql-injection
    let _ = sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", name));
}

// Message queues: lapin (RabbitMQ) and rdkafka
async fn amqp_worker(channel: lapin::Channel, pool: PgPool) {
    let mut consumer = channel
        .basic_consume("jobs", "worker", BasicConsumeOptions::default(), FieldTable::default())
        .await
        .unwrap();
    while let Some(delivery) = consumer.next().await {
        let delivery = delivery.unwrap();
        let body = String::from_utf8_lossy(&delivery.data).to_string();
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", body)).fetch_all(&pool).await;
    }
}

async fn kafka_worker(consumer: StreamConsumer, pool: PgPool) {
    loop {
        let m = consumer.recv().await.unwrap();
        let key = m.payload_view::<str>().unwrap().unwrap();
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{key}'")).fetch_all(&pool).await;
        let raw = String::from_utf8_lossy(m.payload().unwrap_or_default()).to_string();
        // ruleid: rust-sql-injection
        sqlx::query(&format!("SELECT * FROM t WHERE a = '{}'", raw)).fetch_all(&pool).await;
    }
}

// ---- Other drivers: tokio-postgres, tiberius, scylla, clickhouse ----

async fn pg_handler(State(app): State<App>, Query(q): Query<Search>) -> String {
    let c = app.pg.get().await.unwrap();
    pg_lookup(&c, &q.name).await;
    let t = c.transaction().await.unwrap();
    // ruleid: rust-sql-injection
    t.execute(&format!("DELETE FROM t WHERE a = '{}'", q.name), &[]).await;
    // ok: rust-sql-injection
    t.execute("DELETE FROM t WHERE a = $1", &[&q.name]).await;
    String::new()
}

async fn pg_lookup(c: &tokio_postgres::Client, name: &str) {
    // ruleid: rust-sql-injection
    c.query(&format!("SELECT * FROM t WHERE a = '{}'", name), &[]).await;
    // ruleid: rust-sql-injection
    c.query_one(&format!("SELECT * FROM t WHERE a = '{}'", name), &[]).await;
    // ok: rust-sql-injection
    c.query("SELECT * FROM t WHERE a = $1", &[&name]).await;
}

async fn mssql_handler(State(app): State<App>, Query(q): Query<Search>) -> String {
    let mut tds = app.mssql.lock().await;
    mssql_lookup(&mut tds, &q.name).await;
    String::new()
}

async fn mssql_lookup(m: &mut tiberius::Client<Compat<TcpStream>>, name: &str) {
    // ruleid: rust-sql-injection
    m.query(format!("SELECT * FROM t WHERE a = '{}'", name), &[]).await;
    // ruleid: rust-sql-injection
    m.execute(format!("DELETE FROM t WHERE a = '{}'", name), &[]).await;
    // ruleid: rust-sql-injection
    m.simple_query(format!("SELECT * FROM t WHERE a = '{}'", name)).await;
    // ok: rust-sql-injection
    m.query("SELECT * FROM t WHERE a = @P1", &[&name]).await;
}

async fn cql_handler(State(app): State<App>, Query(q): Query<Search>) -> String {
    let s = &app.scylla;
    // ruleid: rust-sql-injection
    s.query_unpaged(format!("SELECT * FROM ks.t WHERE a = '{}'", q.name), &[]).await;
    // ok: rust-sql-injection
    s.query_unpaged("SELECT * FROM ks.t WHERE a = ?", (&q.name,)).await;
    cql_lookup(s, &q.name).await;
    String::new()
}

async fn cql_lookup(db: &scylla::Session, name: &str) {
    // ruleid: rust-sql-injection
    db.query(format!("SELECT * FROM ks.t WHERE a = '{}'", name), &[]).await;
    // ruleid: rust-sql-injection
    let stmt = Statement::new(format!("SELECT * FROM ks.t WHERE a = '{}'", name));
    // ok: rust-sql-injection
    db.query("SELECT * FROM ks.t WHERE a = ?", (name,)).await;
}

async fn mssql_builder(State(app): State<App>, Query(q): Query<Search>) -> String {
    // ruleid: rust-sql-injection
    let mut query = Query::new(format!("SELECT * FROM t WHERE a = '{}'", q.name));
    // ok: rust-sql-injection
    let mut bound = Query::new("SELECT * FROM t WHERE a = @P1");
    bound.bind(q.name.clone());
    String::new()
}

async fn clickhouse_handler(State(app): State<App>, Query(q): Query<Search>) -> String {
    ch_count(&app.ch, &q.name).await;
    String::new()
}

async fn ch_count(ch: &clickhouse::Client, name: &str) {
    // ruleid: rust-sql-injection
    ch.query(&format!("SELECT count() FROM t WHERE a = '{}'", name)).fetch_one::<u64>().await;
    // ok: rust-sql-injection
    ch.query("SELECT count() FROM t WHERE a = ?").bind(name).fetch_one::<u64>().await;
}

// Tauri: a JSON payload handed to helpers; bound values and ids are not SQL
#[tauri::command]
async fn tauri_route(payload: String, manager: tauri::State<'_, Manager>) -> Result<(), String> {
    let id: Value = serde_json::from_str(&payload).unwrap();
    record_by_id(&payload);
    // ok: rust-sql-injection
    manager.execute(id.connection_id, cmd("GET").arg(&payload)).await;
    Ok(())
}

fn record_by_id(id: &str) {
    let conn = open_db();
    let mut stmt = conn.prepare("SELECT * FROM t WHERE id = ?1").unwrap();
    // ok: rust-sql-injection
    let row = stmt.query_row([id], |r| r.get::<_, String>(0));
    // ok: rust-sql-injection
    let row = conn.query_row("SELECT * FROM t WHERE id = ?1", params![id], |r| r.get::<_, String>(0));
    // ruleid: rust-sql-injection
    let row = conn.query_row(&format!("SELECT * FROM t WHERE id = '{}'", id), [], |r| r.get::<_, String>(0));
    // Known limit: a parameter of a helper function captured inline is not
    // followed (only handler parameters and local variables are).
    // todoruleid: rust-sql-injection
    let row = conn.query_row(&format!("SELECT * FROM t WHERE id = '{id}'"), [], |r| r.get::<_, String>(0));
}
