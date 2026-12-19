// Annotated test file for rust-template-injection. Deliberately vulnerable: do not run.
use axum::extract::{Json, Query, State};
use handlebars::Handlebars;
use minijinja::Environment;
use tera::{Context, Tera};

#[derive(Deserialize)]
struct Render {
    template: String,
    name: String,
}

// Tera one_off with a template from the request
async fn preview(Json(r): Json<Render>) -> String {
    let mut ctx = Context::new();
    ctx.insert("name", &r.name);
    // ruleid: rust-template-injection
    Tera::one_off(&r.template, &ctx, true).unwrap()
}

// template text built from the request
async fn greeting(Query(r): Query<Render>) -> String {
    let source = format!("<p>Hello {}</p>", r.name);
    let mut tera = Tera::default();
    // ruleid: rust-template-injection
    tera.add_raw_template("greeting", &source).unwrap();
    // ruleid: rust-template-injection
    tera.render_str(&source, &Context::new()).unwrap()
}

// Handlebars
async fn hbs(Json(r): Json<Render>, State(reg): State<Handlebars<'static>>) -> String {
    // ruleid: rust-template-injection
    reg.render_template(&r.template, &serde_json::json!({})).unwrap()
}

// MiniJinja
async fn jinja(Json(r): Json<Render>) -> String {
    let mut env = Environment::new();
    // ruleid: rust-template-injection
    env.add_template("t", &r.template).unwrap();
    // ruleid: rust-template-injection
    env.render_str(&r.template, minijinja::context! {}).unwrap()
}

// ---- negatives ----

// value passed as context data
async fn context_only(Query(r): Query<Render>, State(tera): State<Tera>) -> String {
    let mut ctx = Context::new();
    ctx.insert("name", &r.name);
    // ok: rust-template-injection
    tera.render("hello.html", &ctx).unwrap()
}

// constant template source
async fn constant(Query(r): Query<Render>) -> String {
    let mut env = Environment::new();
    // ok: rust-template-injection
    env.add_template("hello", "Hello {{ name }}").unwrap();
    // ok: rust-template-injection
    env.render_str("Hello {{ name }}", minijinja::context! { name => r.name }).unwrap()
}

// templates loaded from disk at startup
fn load(tera: &mut Tera, source: &str) {
    // ok: rust-template-injection
    tera.add_raw_template("custom", source).unwrap();
}

// ---- Adversarial cases ----

async fn r5_user_template(Json(body): Json<Render>) -> String {
    let mut tera = Tera::default();
    // ruleid: rust-template-injection
    tera.render_str(&body.template, &Context::new()).unwrap_or_default()
}

async fn r5_user_data(Json(body): Json<Render>) -> String {
    let mut ctx = Context::new();
    ctx.insert("name", &body.name);
    // ok: rust-template-injection
    Tera::one_off("Hello {{ name }}", &ctx, true).unwrap_or_default()
}

// ---- format! and write! ----

async fn fmt_inline(Query(r): Query<Render>) -> String {
    let body = r.template;
    let source = format!("{{% extends \"base.html\" %}}{body}");
    let mut tera = Tera::default();
    // ruleid: rust-template-injection
    tera.add_raw_template("page", &source).unwrap();
    String::new()
}

async fn fmt_method_arg(Json(r): Json<Render>) -> String {
    // ruleid: rust-template-injection
    Tera::one_off(&format!("<div>{}</div>", r.template.trim()), &Context::new(), true).unwrap()
}

async fn write_template(Json(r): Json<Render>) -> String {
    let mut source = String::new();
    writeln!(source, "<div>{}</div>", r.template).unwrap();
    let mut env = Environment::new();
    // ruleid: rust-template-injection
    env.render_str(&source, minijinja::context! {}).unwrap()
}

// ---- other sources ----

// gRPC (tonic)
#[tonic::async_trait]
impl Renderer for RenderService {
    async fn render(&self, request: tonic::Request<RenderRequest>) -> Result<tonic::Response<RenderReply>, Status> {
        let req = request.into_inner();
        // ruleid: rust-template-injection
        let out = Tera::one_off(&req.template, &Context::new(), true).unwrap();
        Ok(tonic::Response::new(RenderReply { out }))
    }
}

// AWS Lambda (lambda_runtime)
async fn lambda_render(event: LambdaEvent<RenderEvent>) -> Result<String, Error> {
    let tpl = event.payload.template;
    // ruleid: rust-template-injection
    Ok(Tera::one_off(&tpl, &Context::new(), true)?)
}

// WebSocket (axum): text message
async fn ws_render(mut socket: WebSocket) {
    while let Some(Ok(msg)) = socket.recv().await {
        if let Message::Text(text) = msg {
            let mut env = Environment::new();
            // ruleid: rust-template-injection
            env.add_template("live", &text).unwrap();
        }
    }
}

// WebSocket (tokio-tungstenite): match arm
async fn ws_match(mut stream: WebSocketStream<TcpStream>, reg: Handlebars<'static>) {
    while let Some(item) = stream.next().await {
        match item {
            Ok(tungstenite::Message::Text(body)) => {
                // ruleid: rust-template-injection
                let _ = reg.render_template(&body, &serde_json::json!({}));
            }
            _ => {}
        }
    }
}

async fn ws_into_text(msg: Message, tera: &mut Tera) {
    let text = msg.into_text().unwrap();
    // ruleid: rust-template-injection
    tera.render_str(&text, &Context::new()).unwrap();
}

// Tauri command
#[tauri::command]
fn preview_template(template: String, state: tauri::State<'_, AppState>) -> String {
    // ruleid: rust-template-injection
    Tera::one_off(&template, &Context::new(), false).unwrap()
}

// Kafka (rdkafka)
async fn consume(consumer: StreamConsumer, reg: Handlebars<'static>) {
    let m = consumer.recv().await.unwrap();
    let body = m.payload_view::<str>().unwrap().unwrap();
    // ruleid: rust-template-injection
    let _ = reg.render_template(body, &serde_json::json!({}));
}

// AMQP (lapin)
async fn on_delivery(delivery: Delivery, env: &mut Environment<'static>) {
    let tpl = String::from_utf8_lossy(&delivery.data).to_string();
    // ruleid: rust-template-injection
    let _ = env.template_from_str(&tpl);
}

// ---- negatives ----

#[tauri::command]
fn preview_fixed(name: String, state: tauri::State<'_, AppState>) -> String {
    let mut ctx = Context::new();
    ctx.insert("name", &name);
    // ok: rust-template-injection
    Tera::one_off("Hello {{ name }}", &ctx, true).unwrap()
}

async fn fmt_fixed(Query(r): Query<Render>) -> String {
    let name = r.name;
    let header = "<h1>Report</h1>";
    let source = format!("{header}<p>Total</p>");
    let mut tera = Tera::default();
    // ok: rust-template-injection
    tera.add_raw_template("report", &source).unwrap();
    String::new()
}

// Known false positive: names in format! are compared as text, so a tainted
// variable named like a template variable written with escaped braces counts.
async fn fmt_escaped_braces(Query(r): Query<Render>) -> String {
    let name = r.name;
    let header = "<h1>Report</h1>";
    let source = format!("{header}{{{{ name }}}}");
    let mut tera = Tera::default();
    // todook: rust-template-injection
    tera.add_raw_template("report", &source).unwrap();
    String::new()
}

async fn ws_ping(mut socket: WebSocket, tera: &mut Tera) {
    while let Some(Ok(msg)) = socket.recv().await {
        if let Message::Ping(p) = msg {
            // ok: rust-template-injection
            tera.render_str("pong", &Context::new()).unwrap();
        }
    }
}
