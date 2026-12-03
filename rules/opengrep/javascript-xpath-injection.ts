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
