// Annotated test file for javascript-xpath-injection. Deliberately vulnerable: do not run.
import express from "express";
import xpath from "xpath";
import { DOMParser } from "@xmldom/xmldom";
import libxmljs from "libxmljs2";
import { evaluateXPathToNodes, evaluateXPathToFirstNode } from "fontoxpath";

const app = express();
const doc = new DOMParser().parseFromString("<users/>", "text/xml");
const xdoc = libxmljs.parseXml("<users/>");

app.get("/user", (req, res) => {
  // ruleid: javascript-xpath-injection
  const nodes = xpath.select("//user[@name='" + req.query.name + "']", doc);
  res.json(nodes.length);
});

app.post("/login", (req, res) => {
  const { user, pass } = req.body;
  const expr = `//user[name/text()='${user}' and password/text()='${pass}']`;
  // ruleid: javascript-xpath-injection
  const node = xpath.select1(expr, doc);
  res.json(!!node);
});

app.get("/libxml", (req, res) => {
  // libxmljs find/get share their names with countless unrelated methods: not reported.
  // todoruleid: javascript-xpath-injection
  const found = xdoc.find("//item[@id='" + req.params.id + "']");
  // todoruleid: javascript-xpath-injection
  const one = xdoc.get(`//item[@sku='${req.query.sku}']`);
  res.json([found, one]);
});

app.get("/fonto", (req, res) => {
  // ruleid: javascript-xpath-injection
  const n = evaluateXPathToNodes("//book[title='" + req.query.title + "']", doc);
  // ruleid: javascript-xpath-injection
  const f = evaluateXPathToFirstNode(req.query.expr, doc);
  res.json([n, f]);
});

app.get("/ns", (req, res) => {
  // ruleid: javascript-xpath-injection
  const direct = xpath.useNamespaces({ a: "urn:a" })("//a:item[@k='" + req.query.k + "']", doc);
  const select = xpath.useNamespaces({ a: "urn:a" });
  // The selector returned by useNamespaces is called through a local name: not tracked.
  // todoruleid: javascript-xpath-injection
  const r = select("//a:item[@k='" + req.query.k + "']", doc);
  res.json(r);
});

app.get("/variables", (req, res) => {
  // ok: javascript-xpath-injection
  const nodes = xpath.parse("//user[@name=$name]").select({ node: doc, variables: { name: req.query.name } });
  // ok: javascript-xpath-injection
  const n = evaluateXPathToNodes("//book[title=$t]", doc, null, { t: req.query.title });
  res.json([nodes, n]);
});

app.get("/constant", (req, res) => {
  // ok: javascript-xpath-injection
  const nodes = xpath.select("//user[@active='true']", doc);
  res.json(nodes);
});

app.get("/number", (req, res) => {
  const idx = parseInt(req.query.i, 10);
  // ok: javascript-xpath-injection
  const nodes = xpath.select("//user[" + idx + "]", doc);
  res.json(nodes);
});

app.get("/allowlist", (req, res) => {
  const field = req.query.field;
  if (!["name", "email"].includes(field)) return res.sendStatus(400);
  // ok: javascript-xpath-injection
  const nodes = xpath.select("//user/" + field, doc);
  res.json(nodes);
});

app.get("/map-get", (req, res) => {
  const cache = new Map();
  // ok: javascript-xpath-injection
  const v = cache.get(req.query.key);
  res.json(v);
});

// ---- More shapes

app2.get("/xp", (req, res) => {
  // ruleid: javascript-xpath-injection
  res.json(xpath.select("//user[name='" + req.query.name + "']", doc));
});
app2.get("/xp2", (req, res) => {
  // ok: javascript-xpath-injection
  res.json(xpath.select("//user[@active='1']", doc));
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-xpath-injection
  xpath.select("//u[@n='" + v + "']", doc);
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
  // ruleid: javascript-xpath-injection
  xpath.select("//u[@n='" + xfIdent(req.query.v) + "']", doc);
});

app.get("/xfC", (req, res) => {
  // ok: javascript-xpath-injection
  xpath.select("//u[@n='" + xfConst(req.query.v) + "']", doc);
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-xpath-injection
  xpath.select("//u[@n='" + safe + "']", doc);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-xpath-injection
    xpath.select("//u[@n='" + v + "']", doc);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-xpath-injection
  xpath.select("//u[@n='" + v + "']", doc);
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
  // ruleid: javascript-xpath-injection
  xpath.select("//u[@n='" + xfRead(req) + "']", doc);
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-xpath-injection
    xpath.select("//u[@n='" + pv + "']", doc);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-xpath-injection
    xpath.select("//u[@n='" + pv + "']", doc);
  });
});
