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
