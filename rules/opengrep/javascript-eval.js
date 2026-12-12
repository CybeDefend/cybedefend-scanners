// Annotated test file for javascript-eval. Deliberately vulnerable: do not run.
const express = require("express");
const app = express();

app.get("/calc", (req, res) => {
  // ruleid: javascript-eval
  res.send(String(eval(req.query.q)));
});

app.post("/rule", function (req, res) {
  const expr = req.body.expression;
  const wrapped = "return (" + expr + ");";
  // ruleid: javascript-eval
  const fn = new Function("ctx", wrapped);
  res.json(fn({}));
});

app.post("/rule2", (req, res) => {
  const { code } = req.body;
  // ruleid: javascript-eval
  const fn = Function(`return ${code}`);
  res.json(fn());
});

app.get("/later", (req, res) => {
  // ruleid: javascript-eval
  setTimeout("refresh('" + req.query.id + "')", 100);
  res.end();
});

function fromHash() {
  const expr = window.location.hash.slice(1);
  // ruleid: javascript-eval
  return eval(expr);
}

function fromSearch() {
  const params = new URLSearchParams(location.search);
  // ruleid: javascript-eval
  window.eval(params.get("cb"));
}

window.addEventListener("message", (event) => {
  // ruleid: javascript-eval
  eval(event.data.script);
});

window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  // ok: javascript-eval
  eval(event.data.script);
});

app.get("/n", (req, res) => {
  // ok: javascript-eval
  res.send(String(eval(parseInt(req.query.n, 10) + 1)));
});

app.get("/timer", (req, res) => {
  const delay = req.query.delay;
  // ok: javascript-eval
  setTimeout(() => res.send("done"), delay);
});

app.get("/stream", (req, res) => {
  const { pipe, abort } = renderToPipeableStream(req.url, { timeout: req.query.t });
  pipe(res);
  // ok: javascript-eval
  setTimeout(abort, Number(req.query.t) + 1000);
  // ok: javascript-eval
  setInterval(abort, 500);
});

app.get("/timer2", (req, res) => {
  // ok: javascript-eval
  setTimeout(function () { res.send(req.query.msg); }, 10);
});

function constant() {
  // ok: javascript-eval
  return eval("1 + 1");
}

function parse(req) {
  // ok: javascript-eval
  return JSON.parse(req.body.text);
}

function fromConfig(config) {
  // ok: javascript-eval
  return new Function("x", config.formula);
}

// ruleid: javascript-eval
function helper(code) { return eval(code); } // the caller passes req.query.code: followed with --enable-interfile
app.get("/helper", (req) => helper(req.query.code));

// ---- Adversarial cases (evasions and their safe twins)
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "files", version: "1.0.0" });

app.post("/v1", (req, res) => {
  // ruleid: javascript-eval
  res.json(eval(req.body.expr));
});
app.post("/v2", (req, res) => {
  // ruleid: javascript-eval
  res.json(new Function("x", "return " + req.body.expr)(1));
});
app.post("/v3", (req, res) => {
  // ruleid: javascript-eval
  setTimeout("notify('" + req.body.msg + "')", 100);
});
app.post("/v4", (req, res) => {
  const indirect = eval;
  // indirect eval through the comma operator
  // todoruleid: javascript-eval
  res.json((0, eval)(req.body.expr));
});
app.post("/w4", (req, res) => {
  // ok: javascript-eval
  setTimeout(() => notify(req.body.msg), 100);
});
app.post("/w11", (req, res) => {
  // ok: javascript-eval
  res.json(JSON.parse(req.body.expr));
});
server.tool("calc", { expr: z.string() }, async ({ expr }) => {
  // ruleid: javascript-eval
  return { content: [{ type: "text", text: String(eval(expr)) }] };
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-eval
  eval(v);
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
  // ruleid: javascript-eval
  eval(xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-eval
  eval(xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-eval
  eval(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-eval
    eval(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-eval
  eval(v);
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
  // ruleid: javascript-eval
  eval(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-eval
    eval(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-eval
    eval(pv);
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-eval
  eval(r.query.v);
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-eval
  eval(v);
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-eval
  eval(err.body);
});

function p2Worker(job, done, res) {
  // ok: javascript-eval
  eval(job.body);
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-eval
  eval(body.v);
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-eval
  eval(v);
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-eval
  eval(req.path);
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-eval
    eval(chunk.toString());
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-eval
    eval(it.v);
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-eval
    eval(it);
  });
});

// Pass 2: a timer callback whose body builds a string is a function, not code.
const p2Pending = {};

async function p2Record(data) {
  const term = String(data.query).trim().slice(0, 255);
  p2Pending[data.uid] = p2Pending[data.uid] || { timer: 0, queries: [] };
  p2Pending[data.uid].queries.push(term);
  // ok: javascript-eval
  p2Pending[data.uid].timer = setTimeout(async () => {
    if (p2Pending[data.uid] && p2Pending[data.uid].queries) {
      const kept = p2Pending[data.uid].queries.slice();
      const day = new Date();
      await Promise.all(kept.map(async (q) => {
        await db.incr(`searches:${day.getTime()}`, 1, q);
      }));
    }
  }, 5000);
}

app.get("/p2timer", async (req, res) => {
  await p2Record({ query: req.query.term, uid: req.uid, qs: req.query });
  // ok: javascript-eval
  setInterval(function () { log("tick " + req.query.term); }, 500);
  // ruleid: javascript-eval
  setTimeout("run('" + req.query.term + "')", 500);
  res.end();
});
