// Annotated test file for rust-xss. Deliberately vulnerable: do not run.
use actix_web::{get, web, HttpRequest, HttpResponse};
use axum::extract::{Path, Query};
use axum::response::Html;
use maud::{html, PreEscaped};

#[derive(Deserialize)]
struct Greet {
    name: String,
    count: u32,
}

// axum: Html with format!
async fn hello(Query(g): Query<Greet>) -> Html<String> {
    // ruleid: rust-xss
    Html(format!("<h1>Hello {}</h1>", g.name))
}

async fn hello_var(Path(name): Path<String>) -> Html<String> {
    let page = "<p>".to_string() + &name + "</p>";
    // ruleid: rust-xss
    Html(page)
}

// actix-web: text/html body
async fn actix_hello(q: web::Query<Greet>) -> HttpResponse {
    let body = format!("<b>{}</b>", q.name);
    // ruleid: rust-xss
    HttpResponse::Ok().content_type("text/html; charset=utf-8").body(body)
}

#[get("/search")]
async fn actix_search(req: HttpRequest) -> HttpResponse {
    let q = req.query_string().to_owned();
    let body = format!("No results for {}", q);
    // ruleid: rust-xss
    HttpResponse::Ok().content_type(mime::TEXT_HTML_UTF_8).body(body)
}

// maud PreEscaped
async fn maud_raw(Query(g): Query<Greet>) -> maud::Markup {
    let bio = g.name.clone();
    // ruleid: rust-xss
    let raw = PreEscaped(bio.clone());
    // Known limit: the inside of the html! macro is not analysed.
    // todoruleid: rust-xss
    html! { div { (PreEscaped(bio)) (raw) } }
}

// Rocket RawHtml
#[rocket::get("/hi/<name>")]
fn rocket_hi(name: &str) -> rocket::response::content::RawHtml<String> {
    // ruleid: rust-xss
    rocket::response::content::RawHtml(format!("<p>{}</p>", name))
}

// ---- negatives ----

// escaped
async fn escaped(Query(g): Query<Greet>) -> Html<String> {
    let name = html_escape::encode_text(&g.name);
    // ok: rust-xss
    Html(format!("<h1>Hello {}</h1>", name))
}

// rendered by an escaping template engine
async fn template(Query(g): Query<Greet>) -> Html<String> {
    let page = HelloTemplate { name: g.name.clone() };
    // ok: rust-xss
    Html(page.render().unwrap())
}

// maud html! escapes interpolated values
async fn maud_escaped(Query(g): Query<Greet>) -> Html<String> {
    let markup = html! { p { (g.name) } };
    // ok: rust-xss
    Html(markup.into_string())
}

// plain text and JSON responses
async fn plain(q: web::Query<Greet>) -> HttpResponse {
    // ok: rust-xss
    HttpResponse::Ok().content_type("text/plain").body(q.name.clone())
}

// numeric value
async fn numeric(Path(n): Path<u32>) -> Html<String> {
    // ok: rust-xss
    Html(format!("<p>{}</p>", n))
}

// constant markup
async fn constant() -> Html<&'static str> {
    // ok: rust-xss
    Html("<h1>Welcome</h1>")
}

// ---- Adversarial cases ----

async fn r5_reflect(Query(q): Query<Page>) -> Html<String> {
    // ruleid: rust-xss
    Html(format!("<h1>Results for {}</h1>", q.term))
}

async fn r5_escaped(Query(q): Query<Page>) -> Html<String> {
    // ok: rust-xss
    Html(format!("<h1>Results for {}</h1>", html_escape::encode_text(&q.term)))
}

async fn r5_number(Path(id): Path<u32>) -> Html<String> {
    // ok: rust-xss
    Html(format!("<p>Item {}</p>", id))
}

async fn r5_json(Query(q): Query<Page>) -> Json<Value> {
    // ok: rust-xss
    Json(json!({ "term": q.term }))
}
