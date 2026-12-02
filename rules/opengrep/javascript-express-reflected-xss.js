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
