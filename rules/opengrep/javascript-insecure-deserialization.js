// Annotated test file for javascript-insecure-deserialization. Deliberately vulnerable: do not run.
const serialize = require("node-serialize");
const yaml = require("js-yaml");
const express = require("express");
const app = express();

app.get("/profile", (req, res) => {
  const raw = Buffer.from(req.cookies.profile, "base64").toString();
  // ruleid: javascript-insecure-deserialization
  const profile = serialize.unserialize(raw);
  res.json(profile);
});

app.post("/restore", (req, res) => {
  // ruleid: javascript-insecure-deserialization
  res.json(require("node-serialize").unserialize(req.body.state));
});

app.post("/yaml", (req, res) => {
  // ruleid: javascript-insecure-deserialization
  res.json(yaml.load(req.body, { schema: yaml.DEFAULT_FULL_SCHEMA }));
});

app.get("/profile-safe", (req, res) => {
  // ok: javascript-insecure-deserialization
  res.json(JSON.parse(Buffer.from(req.cookies.profile, "base64").toString()));
});

app.post("/yaml-safe", (req, res) => {
  // ok: javascript-insecure-deserialization
  res.json(yaml.load(req.body));
});

function save(state) {
  // ok: javascript-insecure-deserialization
  return serialize.serialize(state);
}

function fixture() {
  // ok: javascript-insecure-deserialization
  return serialize.unserialize('{"a":1}');
}

// ---- Adversarial cases (evasions and their safe twins)
import serialize from "node-serialize";
import yaml from "js-yaml";

app.post("/v11", (req, res) => {
  // ruleid: javascript-insecure-deserialization
  res.json(serialize.unserialize(req.body.data));
});
app.post("/v12", (req, res) => {
  // ruleid: javascript-insecure-deserialization
  res.json(yaml.load(req.body.doc, { schema: yaml.DEFAULT_FULL_SCHEMA }));
});
app.post("/w7", (req, res) => {
  // ok: javascript-insecure-deserialization
  res.json(yaml.load(req.body.doc));
});
app.post("/w8", (req, res) => {
  // ok: javascript-insecure-deserialization
  res.json(JSON.parse(req.body.data));
});
