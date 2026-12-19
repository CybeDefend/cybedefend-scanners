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

// ---- format!, write! and string building ----

// inline capture of a variable
async fn fmt_inline(Query(g): Query<Greet>) -> Html<String> {
    let name = g.name;
    // ruleid: rust-xss
    Html(format!("<h1>{name}</h1>"))
}

// inline capture of a handler parameter
async fn fmt_inline_param(Path(slug): Path<String>) -> Html<String> {
    // ruleid: rust-xss
    Html(format!("<a href=\"/p\">{slug}</a>"))
}

// named argument
async fn fmt_named(Query(g): Query<Greet>) -> Html<String> {
    // ruleid: rust-xss
    Html(format!("<h1>{n}</h1>", n = g.name))
}

// a method call as argument
async fn fmt_method_arg(Query(g): Query<Greet>) -> Html<String> {
    // ruleid: rust-xss
    Html(format!("<h1>{}</h1>", g.name.trim()))
}

async fn fmt_method_arg_let(Query(g): Query<Greet>) -> Html<String> {
    let title = g.name.clone();
    let page = format!("<h1>{}</h1>", title.to_uppercase());
    // ruleid: rust-xss
    Html(page)
}

async fn fmt_format_spec(Query(g): Query<Greet>) -> Html<String> {
    let label = g.name;
    // ruleid: rust-xss
    Html(format!("<td>{label:>12}</td>"))
}

async fn fmt_if_let(Query(g): Query<Opt>) -> Html<String> {
    if let Some(title) = g.title {
        // ruleid: rust-xss
        return Html(format!("<h1>{title}</h1>"));
    }
    Html(String::new())
}

async fn fmt_one_letter(web::Query(q): web::Query<Greet>) -> HttpResponse {
    let body = format!("<p>{}</p>", q.name.trim());
    // ruleid: rust-xss
    HttpResponse::Ok().content_type("text/html").body(body)
}

// write! and writeln! into a String
async fn write_buf(Query(g): Query<Greet>) -> Html<String> {
    let mut out = String::new();
    write!(out, "<li>{}</li>", g.name).unwrap();
    // ruleid: rust-xss
    Html(out)
}

async fn writeln_buf(Query(g): Query<Greet>) -> Html<String> {
    let mut out = String::new();
    writeln!(&mut out, "<li>{}</li>", g.name).unwrap();
    // ruleid: rust-xss
    Html(out)
}

// Known limit: write! whose arguments hold a method call is not followed.
async fn write_buf_method(Query(g): Query<Greet>) -> Html<String> {
    let mut out = String::new();
    write!(out, "<li>{}</li>", g.name.trim()).unwrap();
    // todoruleid: rust-xss
    Html(out)
}

async fn string_building(Query(g): Query<Greet>) -> Html<String> {
    let a = g.name.to_string();
    let b = String::from("<p>") + &a;
    let mut c = String::new();
    c += &b;
    // ruleid: rust-xss
    Html(c)
}

// Tera rendering with autoescape turned off
async fn tera_no_escape(Query(g): Query<Greet>) -> Html<String> {
    let mut ctx = tera::Context::new();
    ctx.insert("name", &g.name);
    // ruleid: rust-xss
    Html(Tera::one_off("<p>{{ name }}</p>", &ctx, false).unwrap())
}

// AWS Lambda behind API Gateway
async fn lambda_page(event: lambda_http::Request) -> Result<Response<Body>, Error> {
    let who = event.query_string_parameters().first("who").unwrap_or("").to_string();
    let page = format!("<p>Hello {who}</p>");
    // ruleid: rust-xss
    Ok(Response::builder().header("content-type", "text/html").body(page.into())?)
}

fn lambda_closure() {
    let handler = service_fn(|event: Request| {
        let who = event.query_string_parameters().first("who").unwrap_or("").to_string();
        // ruleid: rust-xss
        Response::builder().header(CONTENT_TYPE, "text/html").body(format!("<p>{}</p>", who))
    });
}

// Known limit: the inside of an async block (async move { ... }) is not
// analysed.
fn lambda_closure_async() {
    let handler = service_fn(|event: Request| async move {
        let who = event.query_string_parameters().first("who").unwrap_or("").to_string();
        // todoruleid: rust-xss
        Ok::<_, Error>(Response::builder().header(CONTENT_TYPE, "text/html").body(format!("<p>{}</p>", who))?)
    });
}

// ---- format! and friends: negatives ----

async fn fmt_inline_other(Query(g): Query<Greet>) -> Html<String> {
    let name = g.name;
    let label = "Welcome";
    // ok: rust-xss
    Html(format!("<h1>{label}</h1>"))
}

async fn fmt_inline_number(Path(id): Path<u64>) -> Html<String> {
    // ok: rust-xss
    Html(format!("<p>{id}</p>"))
}

async fn fmt_length(Query(g): Query<Greet>) -> Html<String> {
    let name = g.name;
    // ok: rust-xss
    Html(format!("<p>{} characters</p>", name.len()))
}

async fn fmt_escaped_inline(Query(g): Query<Greet>) -> Html<String> {
    let name = g.name;
    let safe = html_escape::encode_text(&name).to_string();
    // ok: rust-xss
    Html(format!("<h1>{safe}</h1>"))
}

async fn fmt_escaped_call(Query(g): Query<Greet>) -> Html<String> {
    // ok: rust-xss
    Html(format!("<h1>{}</h1>", html_escape::encode_text(&g.name).trim()))
}

async fn fmt_one_letter_text(Query(g): Query<Greet>) -> Html<String> {
    let s = g.name;
    // ok: rust-xss
    Html(format!("<h1>Results</h1>{}", totals.sum()))
}

async fn fmt_macro_name(Query(g): Query<Greet>) -> Html<String> {
    let form = g.name;
    // ok: rust-xss
    Html(format!("<p>{}</p>", totals.sum()))
}

// Known false positive: the name is compared as text, so a tainted
// variable whose name is part of another identifier counts.
async fn fmt_substring(Query(g): Query<Greet>) -> Html<String> {
    let tag = g.name;
    // todook: rust-xss
    Html(format!("<p>{}</p>", stats.tags_total()))
}

async fn maud_escaped_param(Query(g): Query<Greet>) -> Html<String> {
    let bio = g.name.clone();
    let markup = html! { div { (bio) (PreEscaped("<hr>")) } };
    // ok: rust-xss
    Html(markup.into_string())
}

async fn tera_escaped(Query(g): Query<Greet>) -> Html<String> {
    let mut ctx = tera::Context::new();
    ctx.insert("name", &g.name);
    // ok: rust-xss
    Html(Tera::one_off("<p>{{ name }}</p>", &ctx, true).unwrap())
}

async fn lambda_json(event: lambda_http::Request) -> Result<Response<Body>, Error> {
    let who = event.query_string_parameters().first("who").unwrap_or("").to_string();
    // ok: rust-xss
    Ok(Response::builder().header("content-type", "application/json").body(serde_json::to_string(&who)?.into())?)
}

// --- A response object's render() writes the HTML as is ---

struct Listing {
    title: String,
}

fn listing_html(l: &Listing) -> String {
    format!("<h3>{}</h3>", l.title)
}

#[handler]
async fn render_raw(req: &mut Request, res: &mut Response) {
    let p = req.uri().path();
    // ruleid: rust-xss
    res.render(Text::Html(format!("<h3>{}</h3>", p)));
}

struct ListingHandler;
#[async_trait]
impl Handler for ListingHandler {
    async fn handle(&self, req: &mut Request, _d: &mut Depot, resp: &mut Response, _c: &mut FlowCtrl) {
        let p = req.uri().path();
        // ruleid: rust-xss
        resp.render(Text::Html(format!("<p>{}</p>", p)));
    }
}

#[handler]
async fn render_through_struct(req: &mut Request, response: &mut Response) {
    let l = Listing { title: req.uri().path().to_string() };
    // ruleid: rust-xss
    response.render(Text::Html(listing_html(&l)));
}

#[handler]
async fn render_template_into_response(req: &mut Request, res: &mut Response) {
    let page = HelloTemplate { name: req.uri().path().to_string() };
    // ok: rust-xss
    res.render(Text::Html(page.render().unwrap()));
}

// --- A borrowed hyper or http request ---

fn hyper_borrowed(req: &hyper::Request<hyper::Body>) -> hyper::Response<hyper::Body> {
    let q = req.uri().query().unwrap_or("").to_string();
    hyper::Response::builder()
        // ruleid: rust-xss
        .header(CONTENT_TYPE, "text/html").body(hyper::Body::from(format!("<p>{}</p>", q)))
        .unwrap()
}

fn http_borrowed_lifetime<'a>(req: &'a mut http::Request<Vec<u8>>) -> http::Response<String> {
    let q = req.uri().query().unwrap_or("").to_string();
    http::Response::builder()
        // ruleid: rust-xss
        .header(CONTENT_TYPE, "text/html").body(format!("<p>{}</p>", q))
        .unwrap()
}

fn hyper_borrowed_escaped<T>(req: &Request<T>) -> hyper::Response<hyper::Body> {
    let q = html_escape::encode_text(req.uri().query().unwrap_or("")).to_string();
    hyper::Response::builder()
        // ok: rust-xss
        .header(CONTENT_TYPE, "text/html").body(hyper::Body::from(format!("<p>{}</p>", q)))
        .unwrap()
}

#[handler]
async fn render_template_named_like_response(req: &mut Request, res: &mut Response) {
    let scores = HelloTemplate { name: req.uri().path().to_string() };
    // ok: rust-xss
    res.render(Text::Html(scores.render().unwrap()));
}
