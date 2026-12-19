// Annotated test file for rust-csv-formula-injection. Deliberately vulnerable: do not run.
use actix_web::{web, HttpResponse};
use serde::Deserialize;

#[derive(Deserialize)]
struct ExportQuery {
    name: String,
    count: String,
}

fn escape_csv_cell(v: &str) -> String {
    if v.starts_with(['=', '+', '-', '@']) { format!("'{}", v) } else { v.to_string() }
}

async fn export(q: web::Query<ExportQuery>) -> HttpResponse {
    let mut wtr = csv::Writer::from_writer(vec![]);
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&["Name", &q.name]).unwrap();
    let title = format!("Report for {}", q.name);
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&["Title", &title]).unwrap();
    // ok: rust-csv-formula-injection
    wtr.write_record(&["Name", &escape_csv_cell(&q.name)]).unwrap();
    let n = q.count.parse::<u32>().unwrap_or(0);
    // ok: rust-csv-formula-injection
    wtr.write_record(&["Count", &n.to_string()]).unwrap();
    // ok: rust-csv-formula-injection
    wtr.write_record(&["Name", "Email"]).unwrap();
    // ok: rust-csv-formula-injection
    wtr.write_record(&["Name", &format!("'{}", q.name)]).unwrap();
    HttpResponse::Ok().body(String::from_utf8(wtr.into_inner().unwrap()).unwrap())
}

#[derive(Deserialize, serde::Serialize)]
struct Note {
    title: String,
}

async fn serialize(body: web::Json<Note>) -> HttpResponse {
    let mut writer = csv::Writer::from_writer(vec![]);
    let note = body.into_inner();
    // ruleid: rust-csv-formula-injection
    writer.serialize(&note).unwrap();
    let json = serde_json::to_string(&note).unwrap();
    // ok: rust-csv-formula-injection
    serializer.serialize_str("const").unwrap();
    HttpResponse::Ok().body(json)
}

// ---- format! and write! ----

async fn fmt_inline(q: web::Query<ExportQuery>) -> HttpResponse {
    let mut wtr = csv::Writer::from_writer(vec![]);
    let name = q.name.clone();
    let label = format!("{name} (export)");
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&["Label", &label]).unwrap();
    HttpResponse::Ok().finish()
}

async fn fmt_method_arg(q: web::Query<ExportQuery>) -> HttpResponse {
    let mut wtr = csv::Writer::from_writer(vec![]);
    // ruleid: rust-csv-formula-injection
    wtr.write_field(format!("{}", q.name.trim())).unwrap();
    // ok: rust-csv-formula-injection
    wtr.write_field(format!("'{}", q.name.trim())).unwrap();
    HttpResponse::Ok().finish()
}

// ---- other sources ----

// gRPC (tonic)
#[tonic::async_trait]
impl Exporter for ExportService {
    async fn export(&self, request: Request<ExportRequest>) -> Result<Response<ExportReply>, Status> {
        let req = request.into_inner();
        let mut wtr = csv::Writer::from_writer(vec![]);
        // ruleid: rust-csv-formula-injection
        wtr.write_record(&[req.title.as_str(), "x"]).unwrap();
        Ok(Response::new(ExportReply::default()))
    }
}

// AWS Lambda (lambda_runtime)
async fn lambda_export(event: LambdaEvent<ExportEvent>) -> Result<Vec<u8>, Error> {
    let mut wtr = csv::Writer::from_writer(vec![]);
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&[event.payload.title.as_str()])?;
    Ok(wtr.into_inner()?)
}

// Tauri command
#[tauri::command]
fn export_rows(rows: Vec<String>, app: tauri::AppHandle) -> Result<(), String> {
    let mut wtr = csv::Writer::from_path("export.csv").map_err(|e| e.to_string())?;
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&rows).map_err(|e| e.to_string())?;
    Ok(())
}

// Kafka (rdkafka)
async fn archive(m: OwnedMessage, wtr: &mut csv::Writer<File>) {
    let line = String::from_utf8_lossy(m.payload().unwrap_or_default()).to_string();
    // ruleid: rust-csv-formula-injection
    wtr.write_record(&[line]).unwrap();
}

// WebSocket (axum)
async fn ws_log(mut socket: WebSocket, wtr: &mut csv::Writer<File>) {
    while let Some(Ok(Message::Text(t))) = socket.recv().await {
        // ruleid: rust-csv-formula-injection
        wtr.write_field(t.as_str()).unwrap();
    }
}

// ---- negatives ----

#[tauri::command]
fn export_count(count: u32, app: tauri::AppHandle) -> Result<(), String> {
    let mut wtr = csv::Writer::from_path("count.csv").map_err(|e| e.to_string())?;
    // ok: rust-csv-formula-injection
    wtr.write_record(&[count.to_string()]).map_err(|e| e.to_string())?;
    Ok(())
}
