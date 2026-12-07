// Annotated test file for rust-path-traversal. Deliberately vulnerable: do not run.
use actix_files::NamedFile;
use actix_web::{get, web, HttpRequest, HttpResponse};
use axum::extract::{Multipart, Path, Query};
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

// helper without request input
fn read_local(name: &str) -> String {
    // ok: rust-path-traversal
    fs::read_to_string(name).unwrap()
}

// Known limit: a flow through another function is not followed.
async fn through_helper(Query(d): Query<Download>) -> String {
    // todoruleid: rust-path-traversal
    read_local(&d.file)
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
