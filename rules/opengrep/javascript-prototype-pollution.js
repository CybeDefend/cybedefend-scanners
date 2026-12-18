// Annotated test file for javascript-prototype-pollution. Deliberately vulnerable: do not run.
const _ = require("lodash");
const express = require("express");
const app = express();
const settings = {};

app.post("/settings", (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: javascript-prototype-pollution
  settings[section][key] = value;
  res.end();
});

app.post("/prefs", (req, res) => {
  const prefs = {};
  for (const entry of req.body.entries) {
    // ruleid: javascript-prototype-pollution
    prefs[entry.group][entry.name] = entry.value;
  }
  res.json(prefs);
});

app.post("/set-path", (req, res) => {
  const config = {};
  // ruleid: javascript-prototype-pollution
  _.set(config, req.body.path, req.body.value);
  res.json(config);
});

app.post("/set-query", (req, res) => {
  const store = {};
  // ruleid: javascript-prototype-pollution
  store[req.query.a][req.query.b][req.query.c] = 1;
  res.end();
});

app.post("/guarded", (req, res) => {
  const { section, key, value } = req.body;
  if (section === "__proto__" || section === "constructor") return res.sendStatus(400);
  // ok: javascript-prototype-pollution
  settings[section][key] = value;
  res.end();
});

app.post("/allowlist", (req, res) => {
  const { section, key, value } = req.body;
  if (!["ui", "mail"].includes(section)) return res.sendStatus(400);
  // ok: javascript-prototype-pollution
  settings[section][key] = value;
  res.end();
});

app.post("/one-level", (req, res) => {
  const counts = {};
  // ok: javascript-prototype-pollution
  counts[req.body.key] = 1;
  res.json(counts);
});

app.post("/index", (req, res) => {
  const grid = [[0, 0], [0, 0]];
  // ok: javascript-prototype-pollution
  grid[parseInt(req.body.row, 10)][parseInt(req.body.col, 10)] = 1;
  res.json(grid);
});

app.post("/fixed-path", (req, res) => {
  const config = {};
  // ok: javascript-prototype-pollution
  _.set(config, "profile.name", req.body.name);
  res.json(config);
});

function merge(target, group, name, value) {
  // ok: javascript-prototype-pollution
  target[group][name] = value;
}

// ---- Adversarial cases (evasions and their safe twins)
import _ from "lodash";

// ---- prototype pollution
app.post("/pp1", (req, res) => {
  // ruleid: javascript-prototype-pollution
  _.set(settings, req.body.path, req.body.value);
});
app.post("/pp2", (req, res) => {
  const { section, key, value } = req.body;
  // ruleid: javascript-prototype-pollution
  config[section][key] = value;
});
app.post("/pp5", (req, res) => {
  // ok: javascript-prototype-pollution
  Object.assign(profile, { name: req.body.name });
});
app.post("/pp6", (req, res) => {
  const { section, key, value } = req.body;
  if (section === "__proto__" || key === "__proto__" || section === "constructor") return res.sendStatus(400);
  // ok: javascript-prototype-pollution
  config[section][key] = value;
});
app.post("/pp7", (req, res) => {
  const store = new Map();
  // ok: javascript-prototype-pollution
  store.set(req.body.key, req.body.value);
});
app.post("/pp8", (req, res) => {
  const { key, value } = req.body;
  // ok: javascript-prototype-pollution
  cache[key] = value;
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-prototype-pollution
  settings[v][v] = v;
}

app.get("/xfA", (req, res) => {
  xfSink(req.body.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", (req, res) => {
  // ruleid: javascript-prototype-pollution
  settings[xfIdent(req.body.v)][xfIdent(req.body.v)] = xfIdent(req.body.v);
});

app.get("/xfC", (req, res) => {
  // ok: javascript-prototype-pollution
  settings[xfConst(req.body.v)][xfConst(req.body.v)] = xfConst(req.body.v);
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-prototype-pollution
  settings[safe][safe] = safe;
}

app.get("/xfD", (req, res) => {
  xfClean(req.body.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-prototype-pollution
    settings[v][v] = v;
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.body.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-prototype-pollution
  settings[v][v] = v;
}
function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", (req, res) => {
  xfOuter(req.body.v, res);
});

function xfRead(req) {
  return req.body.v;
}

app.get("/xfG", (req, res) => {
  // ruleid: javascript-prototype-pollution
  settings[xfRead(req)][xfRead(req)] = xfRead(req);
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.body.v).then((pv) => {
    // ruleid: javascript-prototype-pollution
    settings[pv][pv] = pv;
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-prototype-pollution
    settings[pv][pv] = pv;
  });
});

// Pass 3: the lodash setters imported by name.
const { set } = require("lodash");
const setPath = require("lodash/set");

app.post("/p3deep", (req, res) => {
  const result = {};
  // ruleid: javascript-prototype-pollution
  set(result, req.body.path, req.body.value);
  // ruleid: javascript-prototype-pollution
  setPath(result, req.body.path, req.body.value);
  // ok: javascript-prototype-pollution
  set(result, "limits.max", req.body.value);
  res.json(result);
});

// The keys of a nested request object walked with a destructuring for...of
// (for (const [key, value] of Object.entries(level))): Opengrep does not see
// the names the loop declares, so the key is not followed.
app.get("/p3walk", (req, res) => {
  const out = {};
  for (const [key, value] of Object.entries(req.query.deep)) {
    // todoruleid: javascript-prototype-pollution
    set(out, [key, "limit"], value);
  }
  for (const key of Object.keys(req.query.deep)) {
    // ruleid: javascript-prototype-pollution
    set(out, [key, "limit"], 1);
  }
  res.json(out);
});
