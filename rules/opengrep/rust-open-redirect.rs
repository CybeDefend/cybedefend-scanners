// Annotated test file for rust-open-redirect. Deliberately vulnerable: do not run.
use actix_web::{http::header, web, HttpRequest, HttpResponse};
use axum::extract::{Form, Query};
use axum::response::Redirect;

#[derive(Deserialize)]
struct Next {
    next: String,
    page: String,
}

// axum: Redirect::to with a query value
async fn login_done(Query(n): Query<Next>) -> Redirect {
    // ruleid: rust-open-redirect
    Redirect::to(&n.next)
}

async fn login_form(Form(n): Form<Next>) -> Redirect {
    let target = n.next.clone();
    // ruleid: rust-open-redirect
    axum::response::Redirect::temporary(&target)
}

// actix-web: Location header from the query string
async fn actix_redirect(q: web::Query<Next>) -> HttpResponse {
    // ruleid: rust-open-redirect
    HttpResponse::Found().append_header((header::LOCATION, q.next.as_str())).finish()
}

async fn actix_insert(req: HttpRequest) -> HttpResponse {
    let target = req.headers().get("referer").unwrap().to_str().unwrap().to_string();
    // ruleid: rust-open-redirect
    HttpResponse::SeeOther().insert_header(("Location", target)).finish()
}

// Rocket
#[rocket::get("/go?<to>")]
fn go(to: String) -> rocket::response::Redirect {
    // ruleid: rust-open-redirect
    rocket::response::Redirect::to(to)
}

// host taken from the request
async fn host_prefix(Query(n): Query<Next>) -> Redirect {
    let url = format!("https://{}/home", n.next);
    // ruleid: rust-open-redirect
    Redirect::to(&url)
}

// ---- negatives ----

// local path with a fixed first segment
async fn local_path(Query(n): Query<Next>) -> Redirect {
    let url = format!("/pages/{}", n.page);
    // ok: rust-open-redirect
    Redirect::to(&url)
}

// fixed host, value in the query string
async fn fixed_host(Query(n): Query<Next>) -> Redirect {
    let url = format!("https://accounts.example.com/login?next={}", n.page);
    // ok: rust-open-redirect
    Redirect::to(&url)
}

// checked to be a local path
async fn checked(Query(n): Query<Next>) -> Redirect {
    if !n.next.starts_with('/') || n.next.starts_with("//") {
        return Redirect::to("/");
    }
    // ok: rust-open-redirect
    Redirect::to(&n.next)
}

// host compared after parsing
async fn host_checked(Query(n): Query<Next>) -> Redirect {
    let url = url::Url::parse(&n.next).unwrap();
    if url.host_str() != Some("example.com") {
        return Redirect::to("/");
    }
    // ok: rust-open-redirect
    Redirect::to(url.as_str())
}

// allowlist of destinations
async fn allowlisted(Query(n): Query<Next>) -> Redirect {
    if !ALLOWED_REDIRECTS.contains(&n.next.as_str()) {
        return Redirect::to("/");
    }
    // ok: rust-open-redirect
    Redirect::to(&n.next)
}

// host compared inside a closure
async fn bypass_list(Query(n): Query<Next>, State(cfg): State<Config>) -> Redirect {
    let url = url::Url::parse(&n.next).unwrap();
    let bypass = cfg.bypass_domains.iter().any(|d| url.domain().is_some_and(|h| h == d));
    if bypass {
        // ok: rust-open-redirect
        return Redirect::to(url.as_str());
    }
    Redirect::to("/")
}

// a validation function was called on the value
async fn validated(Query(n): Query<Next>) -> Result<Redirect, Error> {
    let url = url::Url::parse(&n.next)?;
    validate_redirect_target(&url)?;
    // ok: rust-open-redirect
    Ok(Redirect::to(url.as_str()))
}

// constant and configuration targets
async fn constant(State(cfg): State<Config>) -> Redirect {
    // ok: rust-open-redirect
    Redirect::to("/dashboard");
    // ok: rust-open-redirect
    Redirect::permanent(&cfg.public_url)
}

// target read back from storage, not from the request
async fn stored(Path(id): Path<String>, State(pool): State<PgPool>) -> HttpResponse {
    let target = std::fs::read_to_string(format!("links/{}", id)).unwrap();
    // ok: rust-open-redirect
    HttpResponse::Found().append_header(("Location", target)).finish()
}

async fn stored_db(Path(slug): Path<String>, State(pool): State<PgPool>) -> Redirect {
    let link = Link::read_by_slug(&pool, &slug).await.unwrap();
    // ok: rust-open-redirect
    Redirect::to(&link.url)
}

// a non-Location header
async fn other_header(q: web::Query<Next>) -> HttpResponse {
    // ok: rust-open-redirect
    HttpResponse::Ok().insert_header(("X-Page", q.page.as_str())).finish()
}

// ---- Adversarial cases ----

async fn r5_next(Query(q): Query<Login>) -> Redirect {
    let next = q.next.clone().unwrap_or_else(|| "/".to_string());
    // ruleid: rust-open-redirect
    Redirect::to(&next)
}

async fn r5_local_only(Query(q): Query<Login>) -> Redirect {
    let next = q.next.clone().unwrap_or_default();
    if !next.starts_with('/') || next.starts_with("//") {
        return Redirect::to("/");
    }
    // ok: rust-open-redirect
    Redirect::to(&next)
}

async fn r5_fixed_prefix(Path(id): Path<String>) -> Redirect {
    // ok: rust-open-redirect
    Redirect::to(&format!("/items/{}", id))
}

// ---- format! and write! ----

async fn fmt_inline(Query(n): Query<Next>) -> Redirect {
    let next = n.next;
    // ruleid: rust-open-redirect
    Redirect::to(&format!("{next}?from=login"))
}

async fn fmt_method_arg(Query(n): Query<Next>) -> Redirect {
    let url = format!("https://{}/home", n.next.trim());
    // ruleid: rust-open-redirect
    Redirect::to(&url)
}

async fn fmt_named(Form(n): Form<Next>) -> Redirect {
    // ruleid: rust-open-redirect
    Redirect::temporary(&format!("{base}/done", base = n.next))
}

// AWS Lambda behind API Gateway (lambda_http)
async fn lambda_redirect(event: lambda_http::Request) -> Result<Response<Body>, Error> {
    let next = event.query_string_parameters().first("next").unwrap_or("/").to_string();
    // ruleid: rust-open-redirect
    Ok(Response::builder().status(302).header(LOCATION, next).body(Body::Empty)?)
}

// ---- negatives ----

async fn fmt_local_path(Query(n): Query<Next>) -> Redirect {
    // ok: rust-open-redirect
    Redirect::to(&format!("/pages/{}", n.page.trim()))
}

async fn fmt_local_inline(Query(n): Query<Next>) -> Redirect {
    let page = n.page;
    // ok: rust-open-redirect
    Redirect::to(&format!("/pages/{page}"))
}

async fn fmt_fixed_host(Query(n): Query<Next>) -> Redirect {
    let page = n.page;
    // ok: rust-open-redirect
    Redirect::to(&format!("https://app.example.com/p/{}", page.trim()))
}

// the request's query string kept after a fixed local path
async fn keep_query(req: HttpRequest) -> Redirect {
    let query = req.query_string().replace("thumbnail=", "size=");
    let base = "/files/v2";
    // ok: rust-open-redirect
    Redirect::to(format!("{base}?{query}"))
}

// Known false positive: the target starts with what a function of the
// program returns (here a fixed local path); the analysis does not know it.
#[rocket::post("/login", data = "<data>")]
fn login_back(data: Form<LoginForm>) -> Redirect {
    let back = data.into_inner().back;
    // todook: rust-open-redirect
    Redirect::to(format!("{}{back}", base_path()))
}

// --- The Host header is request data: connection_info().host() is not a check ---

async fn to_www_inline(req: HttpRequest) -> Redirect {
    let conn = req.connection_info();
    let host = conn.host().to_string();
    let uri = format!("https://www.{host}/");
    // ruleid: rust-open-redirect
    Redirect::to(uri)
}

async fn to_www_positional(req: HttpRequest) -> Redirect {
    let info = req.connection_info();
    let host = info.host().to_string();
    let uri = format!("https://www.{}/", host);
    // ruleid: rust-open-redirect
    Redirect::to(uri)
}

async fn to_www_chained(req: HttpRequest) -> Redirect {
    let host = req.connection_info().host().to_string();
    // ruleid: rust-open-redirect
    Redirect::to(format!("https://www.{}/", host))
}

async fn parsed_host_checked(Query(n): Query<Next>) -> Redirect {
    let u = match url::Url::parse(&n.next) {
        Ok(u) => u,
        Err(_) => return Redirect::to("/"),
    };
    if u.host() != Some(url::Host::Domain("example.com")) {
        return Redirect::to("/");
    }
    // ok: rust-open-redirect
    Redirect::to(u.as_str())
}

// --- hyper and http: the Location header named by its full path ---

fn moved_borrowed<T>(req: &hyper::Request<T>) -> hyper::Response<hyper::Body> {
    let dest = format!("/{}", req.uri().path().trim_start_matches("/old"));
    let mut resp = hyper::Response::new(hyper::Body::empty());
    if let Ok(v) = HeaderValue::from_str(&dest) {
        // ruleid: rust-open-redirect
        resp.headers_mut().insert(hyper::header::LOCATION, v);
    }
    resp
}

fn moved_borrowed_lifetime<'a>(req: &'a mut Request<Body>) -> hyper::Response<hyper::Body> {
    let dest = req.uri().query().unwrap_or("/").to_string();
    hyper::Response::builder()
        .status(301)
        // ruleid: rust-open-redirect
        .header(hyper::header::LOCATION, dest)
        .body(hyper::Body::empty())
        .unwrap()
}

fn moved_axum_http(req: axum::http::Request<Body>) -> axum::http::Response<Body> {
    let dest = req.uri().query().unwrap_or("/").to_string();
    let mut resp = axum::http::Response::new(Body::empty());
    // ruleid: rust-open-redirect
    resp.headers_mut().insert(axum::http::header::LOCATION, dest.parse().unwrap());
    resp
}

fn moved_fixed<T>(_req: &hyper::Request<T>) -> hyper::Response<hyper::Body> {
    let mut resp = hyper::Response::new(hyper::Body::empty());
    // ok: rust-open-redirect
    resp.headers_mut().insert(hyper::header::LOCATION, HeaderValue::from_static("/home"));
    resp
}

// --- A middleware that splits the request and redirects to its Host ---

async fn to_www_middleware(req: ServiceRequest, next: Next<impl MessageBody>) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let (req, pl) = req.into_parts();
    let conn = req.connection_info();
    let host = conn.host();
    let path = req.uri().path();
    let uri = format!("https://www.{host}{path}");
    // The request re-bound under its own name by a tuple pattern loses its taint.
    // todoruleid: rust-open-redirect
    let res = Redirect::to(uri).respond_to(&req);
    drop(conn);
    Ok(ServiceResponse::new(req, res).map_into_right_body())
}

// --- A host taken from the application's settings, with the request path after it ---

fn https_from_settings<T>(req: &hyper::Request<T>, settings: &SiteSettings) -> hyper::Response<hyper::Body> {
    let url = format!("https://{}:{}{}", settings.public_host, settings.public_port, req.uri());
    let mut resp = hyper::Response::new(hyper::Body::empty());
    // ok: rust-open-redirect
    resp.headers_mut().insert(LOCATION, HeaderValue::from_str(&url).unwrap());
    resp
}

fn https_from_request_host<T>(req: &hyper::Request<T>) -> hyper::Response<hyper::Body> {
    let host = req.headers().get("host").unwrap().to_str().unwrap();
    let url = format!("https://{}{}", host, req.uri());
    let mut resp = hyper::Response::new(hyper::Body::empty());
    // ruleid: rust-open-redirect
    resp.headers_mut().insert(LOCATION, HeaderValue::from_str(&url).unwrap());
    resp
}
