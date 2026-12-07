// Annotated test file for javascript-require-injection. Deliberately vulnerable: do not run.
const path = require("path");
const express = require("express");
const app = express();
const handlers = { pdf: require("./handlers/pdf"), csv: require("./handlers/csv") };

app.get("/export", (req, res) => {
  // ruleid: javascript-require-injection
  const handler = require("./handlers/" + req.query.format);
  handler(res);
});

app.get("/plugin", async (req, res) => {
  const name = req.query.plugin;
  // ruleid: javascript-require-injection
  const mod = await import(name);
  res.json(mod.info);
});

app.get("/lang", (req, res) => {
  // ruleid: javascript-require-injection
  res.json(require(`./locales/${req.params.lang}.json`));
});

app.get("/export-safe", (req, res) => {
  // ok: javascript-require-injection
  const handler = handlers[req.query.format];
  handler(res);
});

app.get("/allowed", (req, res) => {
  const format = req.query.format;
  if (!["pdf", "csv"].includes(format)) return res.sendStatus(400);
  // ok: javascript-require-injection
  require("./handlers/" + format)(res);
});

app.get("/base", (req, res) => {
  // ok: javascript-require-injection
  res.json(require("./locales/" + path.basename(req.params.lang)));
});

function load(name) {
  // ok: javascript-require-injection
  return require(name);
}

// ok: javascript-require-injection
const fs = require("fs");

// ---- Adversarial cases (evasions and their safe twins)

app.post("/v15", (req, res) => {
  // ruleid: javascript-require-injection
  const plugin = require("./plugins/" + req.query.name);
  res.json(plugin.run());
});
app.post("/v16", async (req, res) => {
  // ruleid: javascript-require-injection
  const mod = await import(`./locales/${req.query.lang}.js`);
  res.json(mod.default);
});
app.post("/w9", (req, res) => {
  const name = LOCALES.includes(req.query.lang) ? req.query.lang : "en";
  // ok: javascript-require-injection
  res.json(require(`./locales/${name}.json`));
});
