// Annotated test file for javascript-ssrf. Deliberately vulnerable: do not run.
const axios = require("axios");
const got = require("got");
const http = require("http");
const https = require("https");
const express = require("express");
const app = express();
const API_BASE = "https://api.example.com";
const client = axios.create({ baseURL: API_BASE });

app.get("/proxy", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await fetch(req.query.url);
  res.send(await r.text());
});

app.post("/webhook-test", async (req, res) => {
  const { callbackUrl } = req.body;
  // ruleid: javascript-ssrf
  await axios.post(callbackUrl, { ping: true });
  res.end();
});

app.get("/avatar", async (req, res) => {
  // ruleid: javascript-ssrf
  const img = await got(`${req.query.host}/avatar.png`).buffer();
  res.send(img);
});

app.get("/sub", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await fetch("https://" + req.query.tenant + ".example.com/status");
  res.json(await r.json());
});

app.get("/raw", (req, res) => {
  // ruleid: javascript-ssrf
  http.get(req.query.target, (r) => r.pipe(res));
});

app.get("/opts", (req, res) => {
  // ruleid: javascript-ssrf
  https.request({ hostname: req.query.host, path: "/" }, (r) => r.pipe(res)).end();
});

app.get("/axios-config", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await axios({ method: "get", url: req.query.u });
  res.json(r.data);
});

app.get("/instance", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await client.get(req.query.path);
  res.json(r.data);
});

app.get("/user/:name", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch("https://api.github.com/users/" + req.params.name);
  res.json(await r.json());
});

app.get("/item/:id", async (req, res) => {
  // ok: javascript-ssrf
  const r = await axios.get(`${API_BASE}/items/${req.params.id}`);
  res.json(r.data);
});

app.get("/env/:id", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(`${process.env.INTERNAL_API}/orders/${req.params.id}?expand=${req.query.expand}`);
  res.json(await r.json());
});

app.get("/search", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(API_BASE + "/search?q=" + encodeURIComponent(req.query.q));
  res.json(await r.json());
});

app.get("/allowed", async (req, res) => {
  const url = new URL(req.query.url);
  if (!isAllowedHost(url.hostname)) return res.sendStatus(400);
  // ok: javascript-ssrf
  const r = await fetch(url, { redirect: "error" });
  res.json(await r.json());
});

app.post("/body", async (req, res) => {
  // ok: javascript-ssrf
  await fetch("https://hooks.example.com/notify", { method: "POST", body: JSON.stringify(req.body) });
  res.end();
});

async function health(serviceUrl) {
  // ok: javascript-ssrf
  return fetch(serviceUrl + "/health");
}

function buildRSSUrl(slug, request) {
  // ok: javascript-ssrf
  let host = request.get("host");
  let proto = request.protocol;
  return `${proto}://${host}/status/${slug}`;
}

app.get("/rss", (request, response) => {
  // ok: javascript-ssrf
  const lang = request.get("Accept-Language");
  response.json({ lang });
});

app.get("/via-request-lib", (req, res) => {
  // ruleid: javascript-ssrf
  request.get(req.query.feed).pipe(res);
});

app.post("/hooks/:id/test", async (req, res) => {
  const hook = await Webhook.findOne({ where: { id: req.params.id } });
  // ok: javascript-ssrf
  await axios.post(hook.url, { ping: true });
  res.end();
});

app.post("/hooks/:id/test2", async (req, res) => {
  const hook = await db.getObject(`webhook:${req.params.id}`);
  // ruleid: javascript-ssrf
  await axios.post(req.body.url || hook.url, { ping: true });
  res.end();
});

// Next.js App Router route handler
async function GET(request) {
  const target = request.nextUrl.searchParams.get("url");
  // ruleid: javascript-ssrf
  const r = await fetch(target);
  return new Response(await r.text());
}

async function POST(request) {
  const { webhookUrl } = await request.json();
  // ruleid: javascript-ssrf
  await axios.post(webhookUrl, { ok: true });
  return Response.json({ ok: true });
}

async function PUT(request) {
  const { id } = await request.json();
  // ok: javascript-ssrf
  await fetch(`${API_BASE}/items/${encodeURIComponent(id)}`, { method: "PUT" });
  return Response.json({ ok: true });
}

// Fastify
fastify.get("/fetch", async (request, reply) => {
  // ruleid: javascript-ssrf
  const res = await got(request.query.src);
  return res.body;
});

// Hapi
server.route({
  method: "POST",
  path: "/preview",
  handler: async (request, h) => {
    // ruleid: javascript-ssrf
    const page = await fetch(request.payload.link);
    return page.text();
  },
});

// GraphQL resolver
const resolvers = {
  Mutation: {
    importFeed: async function importFeed(parent, args, ctx) {
      // ruleid: javascript-ssrf
      const feed = await fetch(args.feedUrl);
      return feed.text();
    },
  },
};

// AWS Lambda
exports.preview = async (event) => {
  const { url } = JSON.parse(event.body);
  // ruleid: javascript-ssrf
  const r = await fetch(url);
  return { statusCode: 200, body: await r.text() };
};

async function proxyFixedHost(request) {
  const url = new URL(request.url);
  const hostname = url.pathname.startsWith("/static/") ? ASSET_HOST : API_HOST;
  const target = new URL(url);
  target.protocol = "https";
  target.hostname = hostname;
  // ok: javascript-ssrf
  return fetch(target, { method: request.method });
}

async function proxyRequestHost(request) {
  const url = new URL(request.url);
  const target = new URL("https://api.example.com/");
  target.hostname = url.searchParams.get("host");
  // ruleid: javascript-ssrf
  return fetch(target);
}

async function proxyRequestHostVar(request) {
  const url = new URL(request.url);
  const host = url.searchParams.get("host");
  const target = new URL(url);
  target.host = host;
  // ruleid: javascript-ssrf
  return fetch(target);
}
