// Annotated test file for javascript-node-vm-code-injection. Deliberately vulnerable: do not run.
const vm = require("vm");
const { runInNewContext } = require("node:vm");
const { VM, NodeVM } = require("vm2");
const express = require("express");
const app = express();

app.post("/sandbox", (req, res) => {
  const context = vm.createContext({ items: [] });
  // ruleid: javascript-node-vm-code-injection
  const out = vm.runInContext(req.body.code, context);
  res.json({ out });
});

app.get("/expr", (req, res) => {
  const source = `result = ${req.query.expr}`;
  // ruleid: javascript-node-vm-code-injection
  runInNewContext(source, { result: null });
  res.end();
});

app.post("/script", (req, res) => {
  const { source } = req.body;
  // ruleid: javascript-node-vm-code-injection
  const script = new vm.Script(source, { filename: "user.js" });
  const { body } = req;
  // ruleid: javascript-node-vm-code-injection
  new vm.Script(body.source); // the whole body destructured out of req
  res.json(script.runInNewContext({}));
});

app.post("/vm2", (req, res) => {
  const sandbox = new VM({ timeout: 100 });
  // ruleid: javascript-node-vm-code-injection
  res.json(sandbox.run(req.body.code));
});

app.post("/nodevm", (req, res) => {
  // ruleid: javascript-node-vm-code-injection
  new NodeVM().run(req.body.code, "x.js");
  res.end();
});

app.get("/safe-template", (req, res) => {
  // ok: javascript-node-vm-code-injection
  const out = vm.runInNewContext("name.toUpperCase()", { name: req.query.name });
  res.send(String(out));
});

app.get("/number", (req, res) => {
  // ok: javascript-node-vm-code-injection
  res.json(vm.runInNewContext(String(Number(req.query.n)) + " * 2"));
});

function compilePlugin(pluginSource) {
  // ok: javascript-node-vm-code-injection
  return new vm.Script(pluginSource);
}

app.post("/other-run", (req, res) => {
  const job = queue.create();
  // ok: javascript-node-vm-code-injection
  job.run(req.body.code);
  res.end();
});

// ---- Adversarial cases (evasions and their safe twins)
import vm from "node:vm";

app.post("/v5", (req, res) => {
  // ruleid: javascript-node-vm-code-injection
  res.json(vm.runInNewContext(req.body.code, {}));
});
app.post("/v6", (req, res) => {
  // ruleid: javascript-node-vm-code-injection
  res.json(new vm.Script(`(${req.body.code})`).runInNewContext({}));
});
app.post("/w10", (req, res) => {
  // ok: javascript-node-vm-code-injection
  res.json(vm.runInNewContext("a + b", { a: req.body.a, b: req.body.b }));
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-node-vm-code-injection
  vm.runInNewContext(v, {});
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
  // ruleid: javascript-node-vm-code-injection
  vm.runInNewContext(xfIdent(req.query.v), {});
});

app.get("/xfC", (req, res) => {
  // ok: javascript-node-vm-code-injection
  vm.runInNewContext(xfConst(req.query.v), {});
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-node-vm-code-injection
  vm.runInNewContext(safe, {});
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-node-vm-code-injection
    vm.runInNewContext(v, {});
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-node-vm-code-injection
  vm.runInNewContext(v, {});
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
  // ruleid: javascript-node-vm-code-injection
  vm.runInNewContext(xfRead(req), {});
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-node-vm-code-injection
    vm.runInNewContext(pv, {});
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-node-vm-code-injection
    vm.runInNewContext(pv, {});
  });
});
