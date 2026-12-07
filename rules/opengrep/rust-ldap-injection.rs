// Annotated test file for rust-ldap-injection. Deliberately vulnerable: do not run.
use actix_web::{web, HttpResponse};
use axum::extract::{Form, Query};
use ldap3::{ldap_escape, LdapConnAsync, Scope};

#[derive(Deserialize)]
struct Login {
    user: String,
    password: String,
}

// filter built with format!
async fn find_user(Query(l): Query<Login>) -> String {
    let (conn, mut ldap) = LdapConnAsync::new("ldap://localhost:389").await.unwrap();
    let filter = format!("(&(objectClass=person)(uid={}))", l.user);
    // ruleid: rust-ldap-injection
    ldap.search("ou=people,dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}

// DN built from the request
async fn bind(web::Form(l): web::Form<Login>) -> HttpResponse {
    let (conn, mut ldap) = LdapConnAsync::new("ldap://localhost:389").await.unwrap();
    let dn = format!("uid={},ou=people,dc=example,dc=org", l.user);
    // ruleid: rust-ldap-injection
    ldap.simple_bind(&dn, &l.password).await;
    HttpResponse::Ok().finish()
}

// streaming search, filter pushed into a String
async fn stream(Form(l): Form<Login>) -> String {
    let mut filter = String::from("(cn=");
    filter.push_str(&l.user);
    filter.push(')');
    // ruleid: rust-ldap-injection
    ldap.streaming_search("dc=example,dc=org", ldap3::Scope::Subtree, &filter, vec!["mail"]).await;
    String::new()
}

// ---- negatives ----

// escaped
async fn escaped(Query(l): Query<Login>) -> String {
    let filter = format!("(uid={})", ldap_escape(&l.user));
    // ok: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    let dn = format!("uid={},dc=example,dc=org", ldap3::dn_escape(&l.user));
    // ok: rust-ldap-injection
    ldap.simple_bind(&dn, &l.password).await;
    String::new()
}

// constant filter, password as bind credential
async fn constant(Query(l): Query<Login>, State(cfg): State<Config>) -> String {
    // ok: rust-ldap-injection
    ldap.search(&cfg.base_dn, Scope::Subtree, "(objectClass=group)", vec!["cn"]).await;
    // ok: rust-ldap-injection
    ldap.simple_bind(&cfg.bind_dn, &l.password).await;
    String::new()
}

// a search method of another type
async fn other_search(Query(l): Query<Login>, State(index): State<Index>) -> String {
    // ok: rust-ldap-injection
    index.search(&l.user);
    String::new()
}

// Rocket route parameter
#[rocket::get("/group/<name>")]
async fn group(name: &str) -> String {
    let filter = "(&(objectClass=groupOfNames)(cn=".to_string() + name + "))";
    // ruleid: rust-ldap-injection
    ldap.search("ou=groups,dc=example,dc=org", Scope::Subtree, &filter, vec!["member"]).await;
    String::new()
}

// header value
async fn by_header(headers: HeaderMap) -> String {
    let user = headers.get("x-remote-user").unwrap().to_str().unwrap().to_string();
    let filter = format!("(uid={})", user);
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}

// validated against an allowlist
async fn allowlisted(Query(l): Query<Login>) -> String {
    if !VALID_USERS.contains(&l.user) {
        return String::new();
    }
    let filter = format!("(uid={})", l.user);
    // ok: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}
