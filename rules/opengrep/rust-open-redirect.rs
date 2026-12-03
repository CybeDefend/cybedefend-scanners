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
