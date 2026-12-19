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

// ---- format! and write! ----

async fn fmt_inline(Query(l): Query<Login>) -> String {
    let user = l.user;
    let filter = format!("(&(objectClass=person)(uid={user}))");
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}

async fn fmt_method_arg(Form(l): Form<Login>) -> String {
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &format!("(uid={})", l.user.trim()), vec!["cn"]).await;
    String::new()
}

async fn fmt_named(Query(l): Query<Login>) -> String {
    let dn = format!("uid={u},ou=people,dc=example,dc=org", u = l.user);
    // ruleid: rust-ldap-injection
    ldap.simple_bind(&dn, &l.password).await;
    String::new()
}

async fn write_filter(Query(l): Query<Login>) -> String {
    let mut filter = String::from("(|");
    write!(filter, "(uid={})(mail={})", l.user, l.user).unwrap();
    filter.push(')');
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}

// ---- other sources ----

// gRPC (tonic)
#[tonic::async_trait]
impl Directory for DirectoryService {
    async fn lookup(&self, request: Request<LookupRequest>) -> Result<Response<LookupReply>, Status> {
        let uid = request.get_ref().uid.clone();
        let filter = format!("(uid={uid})");
        // ruleid: rust-ldap-injection
        self.ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
        Ok(Response::new(LookupReply::default()))
    }
}

// AWS Lambda (lambda_runtime)
async fn lambda_lookup(event: LambdaEvent<LookupEvent>) -> Result<(), Error> {
    let filter = format!("(mail={})", event.payload.email);
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    Ok(())
}

// WebSocket (actix-ws)
async fn ws_lookup(mut stream: actix_ws::MessageStream) {
    while let Some(Ok(msg)) = stream.recv().await {
        match msg {
            actix_ws::Message::Text(text) => {
                let filter = format!("(cn={})", text);
                // ruleid: rust-ldap-injection
                ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
            }
            _ => {}
        }
    }
}

// Tauri command
#[tauri::command]
async fn directory_lookup(name: String, window: tauri::Window) -> Result<(), String> {
    let filter = format!("(cn={name})");
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    Ok(())
}

// Kafka (rdkafka)
async fn sync_user(m: BorrowedMessage<'_>) {
    let uid = std::str::from_utf8(m.payload().unwrap()).unwrap();
    let filter = format!("(uid={})", uid);
    // ruleid: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
}

// MQTT (rumqttc)
async fn on_publish(publish: Publish) {
    let uid = String::from_utf8_lossy(&publish.payload).to_string();
    let dn = format!("uid={},ou=people,dc=example,dc=org", uid);
    // ruleid: rust-ldap-injection
    ldap.simple_bind(&dn, "").await;
}

// ---- negatives ----

async fn fmt_inline_escaped(Query(l): Query<Login>) -> String {
    let user = ldap_escape(&l.user);
    let filter = format!("(uid={user})");
    // ok: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &filter, vec!["cn"]).await;
    String::new()
}

async fn fmt_escaped_call(Query(l): Query<Login>) -> String {
    // ok: rust-ldap-injection
    ldap.search("dc=example,dc=org", Scope::Subtree, &format!("(uid={})", ldap_escape(l.user.trim())), vec!["cn"]).await;
    String::new()
}

#[tauri::command]
async fn directory_count(limit: u32, state: tauri::State<'_, Config>) -> Result<(), String> {
    let filter = format!("(objectClass=person)");
    // ok: rust-ldap-injection
    ldap.search(&state.base_dn, Scope::Subtree, &filter, vec!["cn"]).await;
    Ok(())
}
