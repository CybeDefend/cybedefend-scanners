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
  // todoruleid: javascript-node-vm-code-injection
  new vm.Script(body.source); // destructuring the whole body out of req is not tracked as a source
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
