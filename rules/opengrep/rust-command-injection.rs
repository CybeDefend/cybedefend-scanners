// Annotated test file for rust-command-injection. Deliberately vulnerable: do not run.
use actix_web::{post, web, HttpRequest, HttpResponse};
use axum::extract::{Json, Path, Query};
use std::process::Command;

#[derive(Deserialize)]
struct Job {
    host: String,
    tool: String,
    count: u32,
}

// shell script built from the query string
async fn ping(q: web::Query<Job>) -> HttpResponse {
    let script = format!("ping -c 1 {}", q.host);
    // ruleid: rust-command-injection
    let out = Command::new("sh").arg("-c").arg(&script).output();
    HttpResponse::Ok().finish()
}

// args array form
async fn ping_args(Json(job): Json<Job>) -> String {
    let script = "nslookup ".to_string() + &job.host;
    // ruleid: rust-command-injection
    std::process::Command::new("bash").args(["-c", &script]).status();
    // ruleid: rust-command-injection
    tokio::process::Command::new("/bin/sh").args(&["-c", script.as_str()]).spawn();
    String::new()
}

// command built step by step
async fn stepwise(Query(job): Query<Job>) -> String {
    let line = format!("tar -czf /tmp/out.tgz {}", job.host);
    let mut cmd = Command::new("sh");
    // ruleid: rust-command-injection
    cmd.arg("-c").arg(line);
    cmd.output();
    String::new()
}

// Windows shell
#[post("/run/{tool}")]
async fn windows(path: web::Path<String>) -> HttpResponse {
    let tool = path.into_inner();
    // ruleid: rust-command-injection
    Command::new("cmd").args(["/C", &tool]).output();
    HttpResponse::Ok().finish()
}

// the program itself comes from the request
async fn program(Path(tool): Path<String>) -> String {
    // ruleid: rust-command-injection
    Command::new(&tool).arg("--version").output();
    String::new()
}

async fn header_program(req: HttpRequest) -> HttpResponse {
    let tool = req.headers().get("x-tool").unwrap().to_str().unwrap().to_owned();
    // ruleid: rust-command-injection
    tokio::process::Command::new(tool).output().await;
    HttpResponse::Ok().finish()
}

// Rocket route parameter
#[rocket::get("/dig/<domain>")]
fn dig(domain: &str) -> String {
    // ruleid: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("dig {}", domain)).output();
    String::new()
}

// ---- negatives ----

// each value is its own argument, no shell
async fn direct(Query(job): Query<Job>) -> String {
    // ok: rust-command-injection
    Command::new("ping").arg("-c").arg("1").arg(&job.host).output();
    // ok: rust-command-injection
    Command::new("nslookup").args(["--", job.host.as_str()]).output();
    String::new()
}

// constant script, values as positional parameters
async fn positional(Query(job): Query<Job>) -> String {
    // ok: rust-command-injection
    Command::new("sh").args(["-c", "ping -c 1 \"$1\"", "sh", &job.host]).output();
    String::new()
}

// escaped for the shell
async fn escaped(Query(job): Query<Job>) -> String {
    let host = shlex::try_quote(&job.host).unwrap();
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).output();
    String::new()
}

// numeric value
async fn numeric(Path(n): Path<u32>) -> String {
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("seq {}", n)).output();
    String::new()
}

// allowlisted program
async fn allowlisted(Path(tool): Path<String>) -> String {
    if !ALLOWED_TOOLS.contains(&tool.as_str()) {
        return String::new();
    }
    // ok: rust-command-injection
    Command::new(&tool).output();
    String::new()
}

// program chosen with a match
async fn matched(Path(tool): Path<String>) -> String {
    let program = match tool.as_str() {
        "zip" => "/usr/bin/zip",
        _ => "/usr/bin/tar",
    };
    // ok: rust-command-injection
    Command::new(program).output();
    String::new()
}

// configuration, not the request
fn from_config(cfg: &Config) {
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(&cfg.hook).output();
}

// CLI argument of a local tool is not a request value
fn main() {
    let arg = std::env::args().nth(1).unwrap();
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(arg).output();
}

// ---- Adversarial cases ----

async fn r5_tokio(Query(q): Query<Run>) -> String {
    // ruleid: rust-command-injection
    let out = tokio::process::Command::new(&q.tool).arg("--version").output().await;
    String::new()
}

async fn r5_shell_format(Json(body): Json<Run>) -> String {
    let script = format!("convert {} out.png", body.file);
    // ruleid: rust-command-injection
    std::process::Command::new("sh").arg("-c").arg(&script).status();
    String::new()
}

async fn r5_fixed_program(Json(body): Json<Run>) -> String {
    // The value is one argument of a fixed program: no shell parses it.
    // ok: rust-command-injection
    std::process::Command::new("convert").arg(&body.file).arg("out.png").status();
    String::new()
}

async fn r5_match_tool(Query(q): Query<Run>) -> String {
    let bin = match q.tool.as_str() {
        "png" => "pngcrush",
        _ => "jpegoptim",
    };
    // ok: rust-command-injection
    std::process::Command::new(bin).status();
    String::new()
}

// --- Flows across functions (inter-procedural analysis) ---

// the finding is reported in the helper, where the value is used
async fn flow_via_helper(Query(q): Query<Job>) -> String {
    flow_run(&q.host);
    String::new()
}

fn flow_run(v: &str) {
    // ruleid: rust-command-injection
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", v)).output();
}

async fn flow_via_method(Query(q): Query<Job>) -> String {
    let store = FlowStore::new();
    store.run(&q.host);
    String::new()
}

struct FlowStore;

impl FlowStore {
    fn new() -> FlowStore {
        FlowStore
    }

    fn run(&self, v: &str) {
        // ruleid: rust-command-injection
        let _ = Command::new("sh").arg("-c").arg(format!("ping {}", v)).output();
    }
}

async fn flow_built_by_helper(Query(q): Query<Job>) -> String {
    let built = flow_decorate(&q.host);
    // ruleid: rust-command-injection
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", built)).output();
    String::new()
}

fn flow_decorate(v: &str) -> String {
    format!("{}-suffix", v)
}

async fn flow_constant_from_helper(Query(q): Query<Job>) -> String {
    let fixed = flow_fixed(&q.host);
    // ok: rust-command-injection
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", fixed)).output();
    String::new()
}

fn flow_fixed(_v: &str) -> String {
    "fixed".to_string()
}

async fn flow_number_from_helper(Query(q): Query<Job>) -> String {
    let n = flow_number_of(&q.host);
    // ok: rust-command-injection
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", n)).output();
    String::new()
}

fn flow_number_of(v: &str) -> u32 {
    v.parse::<u32>().unwrap_or(0)
}

fn flow_never_called_with_request_data(v: &str) {
    // ok: rust-command-injection
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", v)).output();
}

// --- warp: the extracted value reaches the closure of the filter chain ---

fn warp_routes() {
    let by_path = warp::path!("run" / String).map(|name: String| {
        let cmd = format!("ls {}", name);
        // ruleid: rust-command-injection
        Command::new("sh").arg("-c").arg(cmd).output();
        "ok"
    });
    let by_number = warp::path!("run" / u32).map(|id: u32| {
        let cmd = format!("ls /srv/{}", id);
        // ok: rust-command-injection
        Command::new("sh").arg("-c").arg(cmd).output();
        "ok"
    });
}

// ---- format!, write! and writeln! forms ----

async fn fmt_inline_param(Path(host): Path<String>) -> String {
    // ruleid: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("ping -c 1 {host}")).output();
    String::new()
}

async fn fmt_method_argument(Json(job): Json<Job>) -> String {
    let line = format!("{} --host {}", job.tool.trim(), job.host);
    // ruleid: rust-command-injection
    Command::new("bash").arg("-c").arg(&line).output();
    String::new()
}

async fn fmt_named_argument(Query(job): Query<Job>) -> String {
    let line = format!("nslookup {h}", h = job.host);
    // ruleid: rust-command-injection
    Command::new("sh").args(["-c", &line]).output();
    String::new()
}

async fn fmt_write_into_string(Query(job): Query<Job>) -> String {
    use std::fmt::Write;
    let host = job.host.clone();
    let mut line = String::from("ping ");
    write!(line, "-c 1 {host}").unwrap();
    // ruleid: rust-command-injection
    Command::new("sh").arg("-c").arg(&line).output();
    String::new()
}

async fn fmt_unrelated_capture(Query(job): Query<Job>) -> String {
    let host = job.host.clone();
    let hostname = "localhost";
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("ping -c 1 {hostname}")).output();
    String::new()
}

// ---- Other sources: gRPC, Lambda, WebSocket, Tauri, message queues ----

#[tonic::async_trait]
impl Runner for RunService {
    async fn run(&self, request: tonic::Request<RunRequest>) -> Result<tonic::Response<RunReply>, Status> {
        let tool = request.into_inner().tool;
        // ruleid: rust-command-injection
        Command::new(&tool).output();
        Ok(tonic::Response::new(RunReply::default()))
    }
}

async fn lambda_handler(event: LambdaEvent<Job>) -> Result<(), Error> {
    let host = event.payload.host;
    // ruleid: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("ping {host}")).output();
    Ok(())
}

async fn ws_loop(mut socket: WebSocket) {
    while let Some(Ok(Message::Text(line))) = socket.recv().await {
        // ruleid: rust-command-injection
        Command::new("sh").arg("-c").arg(line.as_str()).output();
    }
}

#[tauri::command]
fn tauri_open(program: String, app: tauri::AppHandle) -> Result<(), String> {
    // ruleid: rust-command-injection
    Command::new(program).spawn().map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn tauri_ping(count: u32, window: tauri::Window) {
    // ok: rust-command-injection
    Command::new("sh").arg("-c").arg(format!("ping -c {}", count)).output();
}

async fn kafka_jobs(consumer: StreamConsumer) {
    loop {
        let m = consumer.recv().await.unwrap();
        let line = m.payload_view::<str>().unwrap().unwrap().to_string();
        // ruleid: rust-command-injection
        Command::new("sh").arg("-c").arg(&line).output();
    }
}

async fn amqp_jobs(channel: lapin::Channel) {
    let mut consumer = channel.basic_consume("jobs", "w", Default::default(), Default::default()).await.unwrap();
    while let Some(Ok(delivery)) = consumer.next().await {
        let tool = String::from_utf8(delivery.data.clone()).unwrap();
        // ruleid: rust-command-injection
        Command::new(tool).output();
    }
}
