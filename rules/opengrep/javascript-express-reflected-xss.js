// Annotated test file for javascript-express-reflected-xss. Deliberately vulnerable: do not run.
const express = require("express");
const escapeHtml = require("escape-html");
const app = express();

app.get("/hello", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/search", (req, res) => {
  const q = req.query.q;
  // ruleid: javascript-express-reflected-xss
  res.status(200).send(`<p>No results for ${q}</p>`);
});

app.get("/item/:id", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.status(404).send("Unknown item " + req.params.id);
});

app.get("/raw", (req, res) => {
  res.setHeader("Content-Type", "text/html");
  // ruleid: javascript-express-reflected-xss
  res.end("<div>" + req.query.msg + "</div>");
});

app.get("/echo", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send(req.query.text);
});

app.get("/hello-safe", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/json", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send({ query: req.query.q });
});

app.get("/json2", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.json({ message: "Unknown item " + req.params.id });
});

app.get("/text", (req, res) => {
  res.type("text/plain");
  // ok: javascript-express-reflected-xss
  res.send("You searched for " + req.query.q);
});

app.get("/text2", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.type("txt").send("You searched for " + req.query.q);
});

app.get("/count", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send(String(parseInt(req.query.n, 10) * 2));
});

app.get("/user/:id", async (req, res) => {
  const user = await Users.findById(req.params.id);
  // ok: javascript-express-reflected-xss
  res.send(user);
});

app.post("/echo-body", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send(req.body);
});

app.get("/render", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.render("search", { q: req.query.q });
});

// Fastify: the reply is HTML only when typed so.
fastify.get("/hello", async (request, reply) => {
  // ruleid: javascript-express-reflected-xss
  return reply.type("text/html").send(`<h1>Hello ${request.query.name}</h1>`);
});

fastify.get("/hello-text", async (request, reply) => {
  // ok: javascript-express-reflected-xss
  return reply.send(`Hello ${request.query.name}`);
});

// Hapi
server.route({
  method: "GET",
  path: "/greet",
  handler: (request, h) => {
    // ruleid: javascript-express-reflected-xss
    return h.response("<p>" + request.query.name + "</p>").type("text/html");
  },
});

// Next.js / Remix route handler returning HTML
async function GET(request) {
  const q = request.nextUrl.searchParams.get("q");
  // ruleid: javascript-express-reflected-xss
  return new Response(`<p>Results for ${q}</p>`, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function POST(request) {
  const q = request.nextUrl.searchParams.get("q");
  // ok: javascript-express-reflected-xss
  return new Response(JSON.stringify({ q }), { headers: { "Content-Type": "application/json" } });
}

// Hono
hono.get("/page", (c) => {
  // ruleid: javascript-express-reflected-xss
  return c.html(`<div>${c.req.query("msg")}</div>`);
});

// AWS Lambda
exports.page = async (event) => {
  const name = event.queryStringParameters.name;
  // ruleid: javascript-express-reflected-xss
  return { statusCode: 200, headers: { "Content-Type": "text/html" }, body: `<b>${name}</b>` };
};

exports.pageJson = async (event) => {
  const name = event.queryStringParameters.name;
  // ok: javascript-express-reflected-xss
  return { statusCode: 200, headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) };
};

// jQuery in a browser bundle is not a server response.
function show(el, data) {
  // ok: javascript-express-reflected-xss
  $(el).html(data.message);
}

// ---- Adversarial cases (evasions and their safe twins)

app.get("/x1", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>Hello " + req.query.name + "</h1>");
});
app.get("/x2", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send(`<p>No results for ${req.query.q}</p>`);
});
app.get("/x3", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.status(404).send("Not found: " + req.params.page);
});
app.get("/x5", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.json({ q: req.query.q });
});
app.get("/x6", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send("<p>" + escapeHtml(req.query.q) + "</p>");
});
app.get("/x7", (req, res) => {
  res.type("text/plain");
  // ok: javascript-express-reflected-xss
  res.send("echo: " + req.query.q);
});
app.get("/x8", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send({ error: "unknown user " + req.query.name });
});
app.get("/x9", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.status(400).json({ message: `Invalid id ${req.params.id}` });
});
app.get("/x10", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send(he.encode(req.query.q));
});
app.get("/x11", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.render("search", { q: req.query.q });
});
app.get("/x12", (req, res) => {
  const n = parseInt(req.query.n, 10);
  // ok: javascript-express-reflected-xss
  res.send("<p>Page " + n + "</p>");
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>" + v + "</h1>");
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
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>" + xfIdent(req.query.v) + "</h1>");
});

app.get("/xfC", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send("<h1>" + xfConst(req.query.v) + "</h1>");
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-express-reflected-xss
  res.send("<h1>" + safe + "</h1>");
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-express-reflected-xss
    res.send("<h1>" + v + "</h1>");
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>" + v + "</h1>");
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
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>" + xfRead(req) + "</h1>");
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-express-reflected-xss
    res.send("<h1>" + pv + "</h1>");
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-express-reflected-xss
    res.send("<h1>" + pv + "</h1>");
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<p>" + r.query.v + "</p>");
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-express-reflected-xss
  res.send("<p>" + v + "</p>");
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-express-reflected-xss
  res.send("<p>" + err.body + "</p>");
});

function p2Worker(job, done, res) {
  // ok: javascript-express-reflected-xss
  res.send("<p>" + job.body + "</p>");
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<p>" + body.v + "</p>");
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-express-reflected-xss
  res.send("<p>" + v + "</p>");
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<p>" + req.path + "</p>");
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-express-reflected-xss
    res.send("<p>" + chunk.toString() + "</p>");
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-express-reflected-xss
    res.send("<p>" + it.v + "</p>");
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-express-reflected-xss
    res.send("<p>" + it + "</p>");
  });
});
