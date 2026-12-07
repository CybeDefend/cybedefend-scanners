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
