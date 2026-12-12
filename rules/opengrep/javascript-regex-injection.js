// Annotated test file for javascript-regex-injection. Deliberately vulnerable: do not run.
const express = require("express");
const escapeStringRegexp = require("escape-string-regexp");
const _ = require("lodash");
const app = express();

app.get("/search", async (req, res) => {
  // ruleid: javascript-regex-injection
  const re = new RegExp(req.query.q, "i");
  res.json(await Product.find({ name: re }));
});

app.get("/filter", (req, res) => {
  const pattern = "^" + req.query.prefix;
  // ruleid: javascript-regex-injection
  res.json(names.filter((n) => RegExp(pattern).test(n)));
});

app.post("/rule", (req, res) => {
  const { expr } = req.body;
  // ruleid: javascript-regex-injection
  const matcher = new RegExp(`(${expr})+$`);
  res.json(matcher.test(req.body.input));
});

app.get("/search-safe", async (req, res) => {
  // ok: javascript-regex-injection
  const re = new RegExp(escapeStringRegexp(req.query.q), "i");
  res.json(await Product.find({ name: re }));
});

app.get("/lodash", async (req, res) => {
  // ok: javascript-regex-injection
  const re = new RegExp(_.escapeRegExp(req.query.q), "i");
  res.json(await Product.find({ name: re }));
});

app.get("/manual", async (req, res) => {
  const safe = req.query.q.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // ok: javascript-regex-injection
  res.json(await Product.find({ name: new RegExp(safe, "i") }));
});

app.get("/constant", (req, res) => {
  // ok: javascript-regex-injection
  const re = new RegExp("^[a-z]+$", "i");
  res.json(re.test(req.query.name));
});

function build(word) {
  // ok: javascript-regex-injection
  return new RegExp("\\b" + word + "\\b");
}

// ---- Adversarial cases (evasions and their safe twins)

app.post("/v13", (req, res) => {
  // ruleid: javascript-regex-injection
  res.json(new RegExp(req.query.q).test(text));
});
app.post("/v14", (req, res) => {
  // String.match with a request string builds a RegExp too; not a sink to keep precision
  // todoruleid: javascript-regex-injection
  res.json(items.filter((i) => i.name.match(req.query.q)));
});
app.post("/w5", (req, res) => {
  // ok: javascript-regex-injection
  res.json(new RegExp(escapeRegExp(req.query.q), "i").test(text));
});
app.post("/w6", (req, res) => {
  // ok: javascript-regex-injection
  res.json(new RegExp("^" + _.escapeRegExp(req.query.q)).test(text));
});
app.post("/w12", (req, res) => {
  // ok: javascript-regex-injection
  res.json(text.replace(/\s+/g, req.query.sep));
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-regex-injection
  new RegExp(v);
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
  // ruleid: javascript-regex-injection
  new RegExp(xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-regex-injection
  new RegExp(xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-regex-injection
  new RegExp(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-regex-injection
    new RegExp(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-regex-injection
  new RegExp(v);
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
  // ruleid: javascript-regex-injection
  new RegExp(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-regex-injection
    new RegExp(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-regex-injection
    new RegExp(pv);
  });
});
