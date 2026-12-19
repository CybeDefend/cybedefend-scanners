// Annotated test file for rust-path-traversal. Deliberately vulnerable: do not run.
use actix_files::NamedFile;
use actix_web::{get, web, HttpRequest, HttpResponse};
use axum::extract::{Multipart, Path, Query};
use std::collections::HashMap;
use std::fs;
use std::path::{Path as FsPath, PathBuf};
use tokio::fs::File;

#[derive(Deserialize)]
struct Download {
    file: String,
    dir: String,
}

// actix-web: query value joined to a base directory
async fn download(q: web::Query<Download>) -> HttpResponse {
    let path = PathBuf::from("/srv/uploads").join(&q.file);
    // ruleid: rust-path-traversal
    let data = fs::read(&path).unwrap();
    HttpResponse::Ok().body(data)
}

// format! path, async std::fs and tokio::fs
async fn avatar(Path(name): Path<String>) -> Vec<u8> {
    let path = format!("./avatars/{}.png", name);
    // ruleid: rust-path-traversal
    let bytes = tokio::fs::read(&path).await.unwrap();
    // ruleid: rust-path-traversal
    File::open(&path).await.unwrap();
    bytes
}

// write and delete
async fn save(Query(d): Query<Download>, body: String) -> String {
    let target = FsPath::new(&d.dir).join(&d.file);
    // ruleid: rust-path-traversal
    std::fs::write(&target, body).unwrap();
    // ruleid: rust-path-traversal
    fs::remove_file(target).unwrap();
    // ruleid: rust-path-traversal
    fs::rename("/tmp/a", format!("/srv/{}", d.file)).unwrap();
    String::new()
}

// actix-files NamedFile from a match_info value
#[get("/static/{tail:.*}")]
async fn serve(req: HttpRequest) -> actix_web::Result<NamedFile> {
    let tail: PathBuf = req.match_info().query("tail").parse().unwrap();
    let full = PathBuf::from("static").join(tail);
    // ruleid: rust-path-traversal
    Ok(NamedFile::open(full)?)
}

// OpenOptions
async fn append(Path(name): Path<String>) -> String {
    let p = format!("logs/{}", name);
    // ruleid: rust-path-traversal
    std::fs::OpenOptions::new().append(true).open(&p).unwrap();
    String::new()
}

// Rocket route parameter of type &str
#[rocket::get("/raw/<name>")]
fn raw(name: &str) -> Option<String> {
    // ruleid: rust-path-traversal
    std::fs::read_to_string(format!("data/{}", name)).ok()
}

// axum multipart upload: the client chooses the file name
async fn upload(mut multipart: Multipart) -> String {
    while let Some(field) = multipart.next_field().await.unwrap() {
        let name = field.file_name().unwrap().to_string();
        let data = field.bytes().await.unwrap();
        // ruleid: rust-path-traversal
        tokio::fs::write(format!("uploads/{}", name), &data).await.unwrap();
    }
    String::new()
}

// ---- negatives ----

// upload stored under its last component or a generated name
async fn upload_safe(mut multipart: Multipart) -> String {
    while let Some(field) = multipart.next_field().await.unwrap() {
        let name = field.file_name().unwrap().to_string();
        let safe = FsPath::new(&name).file_name().unwrap().to_owned();
        // ok: rust-path-traversal
        tokio::fs::write(FsPath::new("uploads").join(safe), b"").await.unwrap();
        // ok: rust-path-traversal
        tokio::fs::write(format!("uploads/{}", uuid::Uuid::new_v4()), b"").await.unwrap();
    }
    String::new()
}

// only the last component is kept
async fn file_name_only(Query(d): Query<Download>) -> String {
    let name = FsPath::new(&d.file).file_name().unwrap();
    let path = FsPath::new("/srv/uploads").join(name);
    // ok: rust-path-traversal
    fs::read_to_string(path).unwrap()
}

// sanitize-filename
async fn sanitized(Query(d): Query<Download>) -> String {
    let safe = sanitize_filename::sanitize(&d.file);
    // ok: rust-path-traversal
    fs::read_to_string(format!("/srv/uploads/{}", safe)).unwrap()
}

// canonicalized and checked against the base directory
async fn checked(Query(d): Query<Download>) -> String {
    let base = fs::canonicalize("/srv/uploads").unwrap();
    let full = fs::canonicalize(base.join(&d.file)).unwrap();
    if !full.starts_with(&base) {
        return String::new();
    }
    // ok: rust-path-traversal
    fs::read_to_string(&full).unwrap()
}

// rejected when it contains ..
async fn dotdot(Path(name): Path<String>) -> String {
    if name.contains("..") || name.contains('/') {
        return String::new();
    }
    // ok: rust-path-traversal
    fs::read_to_string(format!("data/{}", name)).unwrap()
}

// joined by a project helper that refuses traversal
async fn safe_join_helper(Path(name): Path<String>) -> String {
    let path = safe_path_join("/srv/data", &name).unwrap();
    // ok: rust-path-traversal
    fs::remove_file(&path).unwrap();
    String::new()
}

// numeric identifier
async fn by_id(Path(id): Path<u64>) -> String {
    // ok: rust-path-traversal
    fs::read_to_string(format!("data/{}.json", id)).unwrap()
}

// Rocket's PathBuf guard already refuses .. segments
#[rocket::get("/files/<path..>")]
async fn rocket_files(path: PathBuf) -> Option<rocket::fs::NamedFile> {
    // ok: rust-path-traversal
    rocket::fs::NamedFile::open(FsPath::new("static/").join(path)).await.ok()
}

// path from configuration
async fn config_file(state: web::Data<AppState>) -> String {
    // ok: rust-path-traversal
    fs::read_to_string(&state.config.template_path).unwrap()
}

// helper that a handler calls with request input (through_helper below): the
// finding is reported here, where the file is opened
fn read_local(name: &str) -> String {
    // ruleid: rust-path-traversal
    fs::read_to_string(name).unwrap()
}

async fn through_helper(Query(d): Query<Download>) -> String {
    read_local(&d.file)
}

// helper that no handler calls with request input
fn read_fixture(name: &str) -> String {
    // ok: rust-path-traversal
    fs::read_to_string(name).unwrap()
}

// ---- Adversarial cases ----

async fn r5_join(Path(name): Path<String>) -> Vec<u8> {
    let p = std::path::Path::new("/srv/data").join(&name);
    // ruleid: rust-path-traversal
    tokio::fs::read(&p).await.unwrap_or_default()
}

async fn r5_canonical(Path(name): Path<String>) -> Vec<u8> {
    let base = std::path::Path::new("/srv/data");
    let p = base.join(&name).canonicalize().unwrap();
    if !p.starts_with(base) {
        return vec![];
    }
    // ok: rust-path-traversal
    tokio::fs::read(&p).await.unwrap_or_default()
}

async fn r5_components(Path(name): Path<String>) -> Vec<u8> {
    let rel = std::path::Path::new(&name);
    if rel.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
        return vec![];
    }
    // ok: rust-path-traversal
    std::fs::read(std::path::Path::new("/srv/data").join(rel)).unwrap_or_default()
}

async fn r5_remove(q: web::Query<Download>) -> HttpResponse {
    // ruleid: rust-path-traversal
    std::fs::remove_file(format!("/srv/uploads/{}", q.name));
    HttpResponse::Ok().finish()
}

async fn r5_open_options(Path(name): Path<String>) -> String {
    let target = format!("/srv/logs/{}.log", name);
    // ruleid: rust-path-traversal
    let f = std::fs::OpenOptions::new().append(true).open(&target);
    String::new()
}

async fn r5_uuid(Path(id): Path<uuid::Uuid>) -> Vec<u8> {
    // ok: rust-path-traversal
    std::fs::read(format!("/srv/data/{}.bin", id)).unwrap_or_default()
}

// --- Flows across functions (inter-procedural analysis) ---

// the finding is reported in the helper, where the value is used
async fn flow_via_helper(Query(q): Query<Download>) -> String {
    flow_run(&q.file);
    String::new()
}

fn flow_run(v: &str) {
    // ruleid: rust-path-traversal
    let _ = fs::read_to_string(format!("/srv/data/{}", v));
}

async fn flow_via_method(Query(q): Query<Download>) -> String {
    let store = FlowStore::new();
    store.run(&q.file);
    String::new()
}

struct FlowStore;

impl FlowStore {
    fn new() -> FlowStore {
        FlowStore
    }

    fn run(&self, v: &str) {
        // ruleid: rust-path-traversal
        let _ = fs::read_to_string(format!("/srv/data/{}", v));
    }
}

async fn flow_built_by_helper(Query(q): Query<Download>) -> String {
    let built = flow_decorate(&q.file);
    // ruleid: rust-path-traversal
    let _ = fs::read_to_string(format!("/srv/data/{}", built));
    String::new()
}

fn flow_decorate(v: &str) -> String {
    format!("{}-suffix", v)
}

async fn flow_constant_from_helper(Query(q): Query<Download>) -> String {
    let fixed = flow_fixed(&q.file);
    // ok: rust-path-traversal
    let _ = fs::read_to_string(format!("/srv/data/{}", fixed));
    String::new()
}

fn flow_fixed(_v: &str) -> String {
    "fixed".to_string()
}

async fn flow_number_from_helper(Query(q): Query<Download>) -> String {
    let n = flow_number_of(&q.file);
    // ok: rust-path-traversal
    let _ = fs::read_to_string(format!("/srv/data/{}", n));
    String::new()
}

fn flow_number_of(v: &str) -> u32 {
    v.parse::<u32>().unwrap_or(0)
}

fn flow_never_called_with_request_data(v: &str) {
    // ok: rust-path-traversal
    let _ = fs::read_to_string(format!("/srv/data/{}", v));
}

// --- hyper, tonic and other servers whose handler receives the whole request ---

async fn hyper_static(req: hyper::Request<hyper::body::Incoming>) -> std::io::Result<Vec<u8>> {
    let requested = req.uri().path();
    let path = format!("/srv/www{}", requested);
    // ruleid: rust-path-traversal
    std::fs::read(path)
}

fn afire_static(req: Request, data_dir: &str) -> std::io::Result<Vec<u8>> {
    let requested = req.path.replace("/..", "");
    let path = format!("{}{}", data_dir, requested);
    // ruleid: rust-path-traversal
    std::fs::read(&path)
}

fn afire_static_checked(req: Request, data_dir: &str) -> std::io::Result<Vec<u8>> {
    let requested = safe_path(req.path.to_owned());
    let path = format!("{}{}", data_dir, requested);
    // ok: rust-path-traversal
    std::fs::read(&path)
}

fn afire_static_inline(req: Request, data_dir: &str) -> std::io::Result<Vec<u8>> {
    // A method call written as a format! argument.
    let path = format!("{}{}", data_dir, req.path.replace("/..", ""));
    // ruleid: rust-path-traversal
    std::fs::read(&path)
}

fn client_request(req: reqwest::Request) -> std::io::Result<Vec<u8>> {
    // ok: rust-path-traversal
    std::fs::read(req.url().path())
}

// --- A request the program itself builds and sends is not an input ---

fn sign_outgoing<B>(request: &mut http::Request<B>, key_dir: &str) -> std::io::Result<Vec<u8>> {
    let key_id = request.uri().host().unwrap_or("default");
    // ok: rust-path-traversal
    std::fs::read(format!("{}/{}.pem", key_dir, key_id))
}

fn sdk_request(request: aws_smithy_runtime_api::http::Request, cache: &str) -> std::io::Result<Vec<u8>> {
    // ok: rust-path-traversal
    std::fs::read(format!("{}{}", cache, request.uri()))
}

async fn tonic_read(request: tonic::Request<ReadFileRequest>) -> std::io::Result<Vec<u8>> {
    let name = request.into_inner().name;
    let path = format!("/srv/data/{}", name);
    // ruleid: rust-path-traversal
    std::fs::read(path)
}

// --- A value bound by a match arm on an enum variant (Opengrep 2.2.0) ---

enum FileCommand {
    Read(String),
    Nothing,
}

async fn match_variant(Query(params): Query<HashMap<String, String>>) -> String {
    let command = FileCommand::Read(params.get("file").cloned().unwrap_or_default());
    match command {
        // ruleid: rust-path-traversal
        FileCommand::Read(name) => std::fs::read_to_string(name).unwrap_or_default(),
        FileCommand::Nothing => String::new(),
    }
}

// --- Salvo and Poem handlers take the request by reference ---

#[handler]
async fn salvo_download(req: &mut Request, res: &mut Response) {
    let name = req.query::<String>("file").unwrap_or_default();
    // ruleid: rust-path-traversal
    let data = std::fs::read(format!("/srv/files/{}", name)).unwrap_or_default();
    res.write_body(data).ok();
}

#[handler]
async fn poem_download(req: &Request) -> Vec<u8> {
    let name = req.uri().path().trim_start_matches("/files/").to_string();
    // ruleid: rust-path-traversal
    std::fs::read(format!("/srv/files/{}", name)).unwrap_or_default()
}

#[handler]
async fn poem_query(poem::web::Query(params): poem::web::Query<HashMap<String, String>>) -> Vec<u8> {
    let name = params.get("file").cloned().unwrap_or_default();
    // ruleid: rust-path-traversal
    std::fs::read(name).unwrap_or_default()
}

// ---- format! forms and other sources ----

async fn fmt_inline_param(Path(name): Path<String>) -> std::io::Result<Vec<u8>> {
    // ruleid: rust-path-traversal
    fs::read(format!("/srv/files/{name}"))
}

async fn fmt_named_argument(Query(d): Query<Download>) -> std::io::Result<Vec<u8>> {
    let p = format!("/srv/{dir}/{f}", dir = "files", f = d.file);
    // ruleid: rust-path-traversal
    fs::read(&p)
}

async fn fmt_inline_let(Query(d): Query<Download>) -> std::io::Result<Vec<u8>> {
    let file = d.file.to_lowercase();
    // ruleid: rust-path-traversal
    fs::read_to_string(format!("/srv/files/{file}.txt")).map(|s| s.into_bytes())
}

async fn fmt_inline_sanitized(Query(d): Query<Download>) -> std::io::Result<Vec<u8>> {
    let file = d.file.to_lowercase();
    let stem = "report";
    // ok: rust-path-traversal
    fs::read(format!("/srv/files/{stem}.txt"))
}

#[tauri::command]
fn tauri_read(path: String) -> Result<String, String> {
    // ruleid: rust-path-traversal
    fs::read_to_string(&path).map_err(|e| e.to_string())
}

#[tauri::command]
fn tauri_save(name: &str, contents: &str, app: tauri::AppHandle) -> Result<(), String> {
    // ruleid: rust-path-traversal
    fs::write(format!("/data/{name}.json"), contents).map_err(|e| e.to_string())
}

#[tauri::command]
fn tauri_slot(slot: u8, state: tauri::State<'_, Store>) -> Result<String, String> {
    // ok: rust-path-traversal
    fs::read_to_string(format!("/data/slot-{slot}.json")).map_err(|e| e.to_string())
}

#[tonic::async_trait]
impl Files for FileService {
    async fn get(&self, request: Request<GetFile>) -> Result<Response<FileReply>, Status> {
        let name = &request.get_ref().name;
        // ruleid: rust-path-traversal
        let data = tokio::fs::read(self.root.join(name)).await;
        Ok(Response::new(FileReply::default()))
    }
}

async fn lambda_file(event: LambdaEvent<Download>) -> Result<(), Error> {
    let LambdaEvent { payload, .. } = event;
    // ruleid: rust-path-traversal
    let _ = fs::read(format!("/tmp/{}", payload.file));
    Ok(())
}

async fn ws_files(mut socket: WebSocket) {
    while let Some(Ok(Message::Text(name))) = socket.recv().await {
        // ruleid: rust-path-traversal
        let _ = fs::remove_file(name.as_str());
    }
}

async fn amqp_files(channel: lapin::Channel) {
    let mut consumer = channel.basic_consume("files", "w", Default::default(), Default::default()).await.unwrap();
    while let Some(Ok(delivery)) = consumer.next().await {
        let name = String::from_utf8_lossy(&delivery.data).to_string();
        // ruleid: rust-path-traversal
        let _ = fs::write(format!("/spool/{name}"), b"");
    }
}

async fn multipart_sanitized_by_name(mut payload: Multipart) -> std::io::Result<()> {
    while let Some(field) = payload.try_next().await.unwrap() {
        let Some(cd) = field.content_disposition() else { continue };
        let filename = cd.get_filename().map_or_else(|| "upload".to_string(), sanitize_filename::sanitize);
        // ok: rust-path-traversal
        std::fs::File::create(format!("./tmp/{filename}"))?;
        let raw = cd.get_filename().unwrap_or("upload").to_string();
        // ruleid: rust-path-traversal
        std::fs::File::create(format!("./tmp/{raw}"))?;
    }
    Ok(())
}

// --- A borrowed hyper or http request, with or without a lifetime ---

async fn serve_borrowed_lifetime<'a>(req: &'a mut Request<Body>, root: &FsPath) -> std::io::Result<Vec<u8>> {
    let p = req.uri().path().to_string();
    // ruleid: rust-path-traversal
    tokio::fs::read(root.join(&p)).await
}

async fn serve_borrowed(req: &hyper::Request<hyper::Body>, root: &FsPath) -> std::io::Result<Vec<u8>> {
    let p = req.uri().path().to_string();
    // ruleid: rust-path-traversal
    tokio::fs::read(root.join(&p)).await
}

fn serve_borrowed_generic<T>(req: &http::Request<T>, root: &str) -> std::io::Result<Vec<u8>> {
    let p = req.uri().path();
    // ruleid: rust-path-traversal
    std::fs::read(format!("{}{}", root, p))
}
