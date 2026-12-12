// Annotated test file for javascript-csv-formula-injection. Deliberately vulnerable: do not run.
import express from "express";
import { stringify } from "csv-stringify/sync";
import * as csv from "csv-stringify/sync";
import { Parser } from "@json2csv/plainjs";
import Papa from "papaparse";
import * as fastCsv from "fast-csv";
import { createObjectCsvWriter } from "csv-writer";
import * as XLSX from "xlsx";
import { stringify as qsStringify } from "querystring";

const app = express();

function escapeCsvCell(v: string): string {
  return /^[=+\-@\t\r]/.test(v) ? "'" + v : v;
}

app.get("/export", (req, res) => {
  const name = req.query.name as string;
  // ruleid: javascript-csv-formula-injection
  const out1 = stringify([["Name", name]]);
  // ruleid: javascript-csv-formula-injection
  const out2 = csv.stringify([{ title: `Report ${req.body.title}` }], { header: true });
  // ok: javascript-csv-formula-injection
  const out3 = stringify([["Name", escapeCsvCell(name)]]);
  // ok: javascript-csv-formula-injection
  const out4 = stringify([["Count", parseInt(req.query.count as string, 10)]]);
  // ok: javascript-csv-formula-injection
  const out6 = stringify([["Name", name]], { escape_formulas: true, quoted: true });
  // ok: javascript-csv-formula-injection
  const out5 = stringify([["Name", "Email"]]);
  // ok: javascript-csv-formula-injection
  const qs = qsStringify({ q: name });
  // ok: javascript-csv-formula-injection
  const j = JSON.stringify({ name });
  res.send(out1 + out2 + out3 + out4 + out5 + qs + j);
});

app.post("/json2csv", (req, res) => {
  const rows = req.body.rows;
  const parser = new Parser({ fields: ["a", "b"] });
  // ruleid: javascript-csv-formula-injection
  const text = parser.parse(rows);
  // ruleid: javascript-csv-formula-injection
  const text2 = new Parser().parse([{ note: req.body.note }]);
  // ok: javascript-csv-formula-injection
  const url = new URL("https://example.com").searchParams.toString();
  res.send(text + text2 + url);
});

app.post("/papa", async (req, res) => {
  const { comment } = req.body;
  // ruleid: javascript-csv-formula-injection
  const out = Papa.unparse([[comment]]);
  // ok: javascript-csv-formula-injection
  const escaped = Papa.unparse([[comment]], { escapeFormulae: true });
  // ok: javascript-csv-formula-injection
  const safe = Papa.unparse([["'" + comment]]);
  // ruleid: javascript-csv-formula-injection
  const buf = await fastCsv.writeToString([[comment]]);
  const writer = createObjectCsvWriter({ path: "out.csv", header: [{ id: "c", title: "C" }] });
  // ruleid: javascript-csv-formula-injection
  await writer.writeRecords([{ c: comment }]);
  res.send(out + safe + buf);
});

app.post("/checked", async (req, res) => {
  let title = String(req.body.title);
  if (title.startsWith("=") || title.startsWith("+")) {
    title = title.slice(1);
  }
  // ok: javascript-csv-formula-injection
  const a = stringify([[title]]);
  const cleaned = req.body.label.replace(/^[=+\-@]+/, "");
  // ok: javascript-csv-formula-injection
  const b = stringify([[cleaned]]);
  const kind = req.query.kind as string;
  if (["open", "closed"].includes(kind)) {
    // ok: javascript-csv-formula-injection
    res.send(stringify([[kind]]));
  }
  // Rows read back from the database are stored data, not request text (known limit).
  const orders = await db.order.findMany({ where: { customerId: req.params.id } });
  // ok: javascript-csv-formula-injection
  res.send(a + b + stringify(orders.map((o) => [o.ref, o.note])));
});

app.post("/sheet", (req, res) => {
  const ws = XLSX.utils.aoa_to_sheet([[req.body.name]]);
  // ruleid: javascript-csv-formula-injection
  const text = XLSX.utils.sheet_to_csv(ws);
  const cell = sheet.getCell("A1");
  // ruleid: javascript-csv-formula-injection
  cell.value = { formula: req.body.expr, result: 0 };
  // ok: javascript-csv-formula-injection
  cell.value = { formula: "SUM(A1:A3)", result: 0 };
  res.send(text);
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-csv-formula-injection
  stringify([["Name", v]]);
}

app.get("/xfA", (req, res) => {
  xfSink(req.query.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", (req, res) => {
  // ruleid: javascript-csv-formula-injection
  stringify([["Name", xfIdent(req.query.v)]]);
});

app.get("/xfC", (req, res) => {
  // ok: javascript-csv-formula-injection
  stringify([["Name", xfConst(req.query.v)]]);
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-csv-formula-injection
  stringify([["Name", safe]]);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-csv-formula-injection
    stringify([["Name", v]]);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-csv-formula-injection
  stringify([["Name", v]]);
}
function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", (req, res) => {
  xfOuter(req.query.v, res);
});

function xfRead(req) {
  return req.query.v;
}

app.get("/xfG", (req, res) => {
  // ruleid: javascript-csv-formula-injection
  stringify([["Name", xfRead(req)]]);
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-csv-formula-injection
    stringify([["Name", pv]]);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-csv-formula-injection
    stringify([["Name", pv]]);
  });
});
