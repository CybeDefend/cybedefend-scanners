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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-require-injection
  require(v);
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
  // ruleid: javascript-require-injection
  require(xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-require-injection
  require(xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-require-injection
  require(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-require-injection
    require(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-require-injection
  require(v);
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
  // ruleid: javascript-require-injection
  require(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-require-injection
    require(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-require-injection
    require(pv);
  });
});

// Pass 2: the messages of a gRPC stream (call.on('data', ...)).
function p2StreamHandler(call) {
  call.on("data", (request) => {
    // ruleid: javascript-require-injection
    import(request.moduleName);
  });
  call.on("end", () => {
    // ok: javascript-require-injection
    import("./cleanup.js");
  });
}

// Pass 3: an anchored test inside a guard that combines several checks.
app.post("/p3plugins", (req, res) => {
  const names = req.body.plugins;
  names.map((moduleName) => {
    if (moduleName.includes(":") || !/^[a-z0-9][a-z0-9._-]*$/i.test(moduleName)) {
      throw new Error("Unsafe plugin name");
    }
    // ok: javascript-require-injection
    return import(moduleName);
  });
  names.map((moduleName) => {
    if (moduleName.includes(":")) {
      throw new Error("Unsafe plugin name");
    }
    // ruleid: javascript-require-injection
    return import(moduleName);
  });
});

app.post("/p3plugin", (req, res) => {
  const name = req.body.plugin;
  if (!name || !isValidPluginName(name)) {
    return res.status(400).end();
  }
  // ok: javascript-require-injection
  require(name);
});

app.post("/p3plugin2", (req, res) => {
  const name = req.body.plugin;
  if (!name || !ALLOWED_PLUGINS.includes(name)) {
    throw new Error("unknown plugin");
  }
  // ok: javascript-require-injection
  require(name);
});

app.post("/p3plugin3", (req, res) => {
  const name = req.body.plugin;
  if (!name || name.length > 100) {
    throw new Error("bad plugin");
  }
  // ruleid: javascript-require-injection
  require(name);
});
