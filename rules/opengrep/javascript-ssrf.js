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

// ---- Adversarial cases (evasions and their safe twins)
import axios from "axios";
import got from "got";
import http from "http";
import https from "node:https";
import { request } from "undici";
import fetch from "node-fetch";

app.get("/r1", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await fetch(req.query.url);
  res.send(await r.text());
});
app.get("/r2", async (req, res) => {
  const target = new URL(req.query.url);
  // ruleid: javascript-ssrf
  const r = await fetch(target);
  res.send(await r.text());
});
app.get("/r3", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await axios.get(`http://${req.query.host}/status`);
  res.json(r.data);
});
app.post("/r4", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await axios({ method: "post", url: req.body.webhook, data: {} });
  res.json(r.data);
});
app.get("/r5", (req, res) => {
  // ruleid: javascript-ssrf
  https.get(req.query.url, (r) => r.pipe(res));
});
app.get("/r6", async (req, res) => {
  // ruleid: javascript-ssrf
  const { body } = await request(req.query.url);
  res.send(await body.text());
});
app.get("/r7", async (req, res) => {
  const client = axios.create({ timeout: 1000 });
  // ruleid: javascript-ssrf
  const r = await client.get(req.query.url);
  res.json(r.data);
});
app.get("/r8", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await got(req.query.url).json();
  res.json(r);
});
app.get("/r9", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await fetch(new Request(req.query.url));
  res.send(await r.text());
});
app.get("/r10", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await globalThis.fetch(req.query.url, { redirect: "manual" });
  res.send(await r.text());
});
app.get("/r11", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await superagent.get(req.query.url);
  res.send(r.text);
});
app.get("/r12", async (req, res) => {
  // ruleid: javascript-ssrf
  http.request({ hostname: req.query.host, path: "/" }, (r) => r.pipe(res)).end();
});
app.get("/r14", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await this.httpService.get(req.query.url).toPromise();
  res.json(r.data);
});
app.get("/r15", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await ofetch(req.query.url);
  res.json(r);
});
app.get("/r16", async (req, res) => {
  // ruleid: javascript-ssrf
  const r = await axios.get("https://" + req.query.sub + ".example.com/x");
  res.json(r.data);
});
// ---- safe twins
app.get("/q1", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(`https://api.example.com/users/${req.params.id}`);
  res.send(await r.text());
});
app.get("/q2", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(`${API_BASE}/users/${req.params.id}`);
  res.send(await r.text());
});
app.get("/q3", async (req, res) => {
  // ok: javascript-ssrf
  const r = await axios.get("https://api.example.com/search", { params: { q: req.query.q } });
  res.json(r.data);
});
app.get("/q4", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch("https://api.example.com/search?q=" + encodeURIComponent(req.query.q));
  res.send(await r.text());
});
app.get("/q5", async (req, res) => {
  const u = new URL(req.query.url);
  if (!ALLOWED_HOSTS.has(u.hostname)) return res.sendStatus(400);
  // ok: javascript-ssrf
  const r = await fetch(u);
  res.send(await r.text());
});
app.post("/q6", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(WEBHOOK_URL, { method: "POST", body: JSON.stringify(req.body) });
  res.send(await r.text());
});
app.get("/q7", async (req, res) => {
  const u = new URL("/v1/items", config.upstream);
  u.searchParams.set("q", req.query.q);
  // ok: javascript-ssrf
  const r = await fetch(u);
  res.send(await r.text());
});
app.get("/q8", async (req, res) => {
  // ok: javascript-ssrf
  const r = await fetch(`https://api.example.com/x`, { headers: { authorization: req.headers.authorization } });
  res.send(await r.text());
});
app.get("/q9", async (req, res) => {
  const endpoint = ENDPOINTS[req.query.service];
  if (!endpoint) return res.sendStatus(404);
  // ok: javascript-ssrf
  const r = await fetch(endpoint);
  res.send(await r.text());
});
app.get("/q10", async (req, res) => {
  const user = await User.findById(req.params.id);
  // ok: javascript-ssrf
  const r = await fetch(user.avatarUrl);
  res.send(await r.text());
});
app.get("/q12", async (req, res) => {
  // ok: javascript-ssrf
  res.json(await store.fetch(req.params.id));
});

// a regex that is not anchored on both ends validates nothing
app.post("/r5/avatar", async (req, res) => {
  const url = req.body.imageUrl;
  if (url.match(/(.)*internal\/metadata(.)*/) !== null) audit(url);
  // ruleid: javascript-ssrf
  const response = await fetch(url);
  res.send(await response.text());
});
app.post("/r5/avatar-checked", async (req, res) => {
  const url = req.body.imageUrl;
  if (!/^https:\/\/cdn\.example\.com\/[\w\/-]+\.png$/.test(url)) return res.sendStatus(400);
  // ok: javascript-ssrf
  const response = await fetch(url);
  res.send(await response.text());
});
// the request library, called as a function
const legacyRequest = require("request");
app.get("/r5/proxy", (req, res) => {
  // ruleid: javascript-ssrf
  legacyRequest(req.query.url, (err, r, body) => res.send(body));
});
app.get("/r5/proxy-options", (req, res) => {
  // ruleid: javascript-ssrf
  legacyRequest({ uri: req.query.url, json: true }, (err, r, body) => res.json(body));
});
app.get("/r5/proxy-fixed", (req, res) => {
  // ok: javascript-ssrf
  legacyRequest("https://status.example.com/health", (err, r, body) => res.send(body));
});

// a link taken from the upstream's answer is not request data
app.get("/r5/calendars", async (req, res) => {
  const token = await fetch(TOKEN_URL, { method: "POST", body: new URLSearchParams({ code: req.query.code }) });
  const body = await token.json();
  let pageUrl = "https://graph.example.com/v1.0/me/calendars";
  const first = await fetch(pageUrl, { headers: { Authorization: "Bearer " + body.access_token } });
  const page = await first.json();
  pageUrl = page["@odata.nextLink"];
  // ok: javascript-ssrf
  const next = await fetch(pageUrl, { headers: { Authorization: "Bearer " + body.access_token } });
  res.json(await next.json());
});
// the account server chosen by a query parameter
app.get("/r5/oauth/callback", async (req, res) => {
  const accountsServer = req.query["accounts-server"];
  const url = `${accountsServer}/oauth/v2/token`;
  // ruleid: javascript-ssrf
  const info = await axios({ method: "post", url: url, data: "code=" + encodeURIComponent(req.query.code) });
  res.json(info.data);
});


// A guard helper called before the request: it throws (or the handler
// returns) when the destination is refused.
app.post("/guard/assert", async (req, res) => {
  const url = req.body.url;
  assertSafeUrl(url);
  // ok: javascript-ssrf
  const r = await axios.get(url);
  res.json(r.data);
});
app.post("/guard/awaited", async (req, res) => {
  const url = req.body.url;
  await validateUrl(url);
  // ok: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/negated", async (req, res) => {
  const url = req.body.url;
  if (!isAllowedUrl(url)) throw new Error("blocked");
  // ok: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/awaited-condition", async (req, res) => {
  const { url } = req.body;
  if (!(await isUrlAllowed(url))) {
    return res.status(400).end();
  }
  // ok: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/address", async (req, res) => {
  const url = req.body.url;
  await ensureNotInternalAddress(url);
  // ok: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/service", async (req, res) => {
  const url = req.body.url;
  await ssrfGuard.check(url);
  // ok: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/options", async (req, res) => {
  const { url, method } = req.body;
  await assertRequestTargetAllowed({ url, method });
  // ok: javascript-ssrf
  const r = await axios({ url, method });
  res.json(r.data);
});
app.post("/guard/config-field", async (req, res) => {
  const config = req.body;
  await assertSafeUrl(config.url);
  // ok: javascript-ssrf
  const r = await axios(config);
  res.json(r.data);
});
app.post("/guard/config-field-read", async (req, res) => {
  const config = req.body;
  await assertSafeUrl(config.url);
  // ok: javascript-ssrf
  const r = await axios.get(config.url);
  res.json(r.data);
});
app.post("/guard/returned", async (req, res) => {
  const url = req.body.url;
  const checked = await validateUrl(url);
  // ok: javascript-ssrf
  const r = await fetch(checked);
  res.json(await r.json());
});
// Helpers whose name says nothing about checking the destination.
app.post("/guard/logged", async (req, res) => {
  const url = req.body.url;
  logUrl(url);
  // ruleid: javascript-ssrf
  const r = await fetch(url);
  res.json(await r.json());
});
app.post("/guard/audited", async (req, res) => {
  const { url, method } = req.body;
  await sendAudit({ url, method });
  // ruleid: javascript-ssrf
  const r = await axios({ url, method });
  res.json(r.data);
});
app.post("/guard/other-field", async (req, res) => {
  const config = req.body;
  await assertSafeUrl(config.callback);
  // ruleid: javascript-ssrf
  const r = await axios(config);
  res.json(r.data);
});
// Only the method and the body come from the request: the destination is fixed.
app.post("/fixed/destination", async (req, res) => {
  // ok: javascript-ssrf
  const r = await axios({ url: API_BASE + "/items", method: req.body.method, data: req.body.item });
  res.json(r.data);
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-ssrf
  await fetch(v);
}

app.get("/xfA", async (req, res) => {
  await xfSink(req.query.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", async (req, res) => {
  // ruleid: javascript-ssrf
  await fetch(xfIdent(req.query.v));
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-ssrf
  await fetch(xfConst(req.query.v));
});

async function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-ssrf
  await fetch(safe);
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.query.v, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-ssrf
    await fetch(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.query.v, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-ssrf
  await fetch(v);
}
async function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", async (req, res) => {
  await xfOuter(req.query.v, res);
});

function xfRead(req) {
  return req.query.v;
}

app.get("/xfG", async (req, res) => {
  // ruleid: javascript-ssrf
  await fetch(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.query.v).then(async (pv) => {
    // ruleid: javascript-ssrf
    await fetch(pv);
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-ssrf
    await fetch(pv);
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-ssrf
  fetch(r.query.v);
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-ssrf
  fetch(v);
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-ssrf
  fetch(err.body);
});

function p2Worker(job, done, res) {
  // ok: javascript-ssrf
  fetch(job.body);
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-ssrf
  fetch(body.v);
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-ssrf
  fetch(v);
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-ssrf
  fetch(req.path);
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-ssrf
    fetch(chunk.toString());
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-ssrf
    fetch(it.v);
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-ssrf
    fetch(it);
  });
});

// Pass 2: a message received on a socket, the request of a gRPC call.
io.on("connection", (socket) => {
  socket.on("preview", async (target, ack) => {
    // ruleid: javascript-ssrf
    const r = await fetch(target);
    ack(r.status);
  });
  socket.on("disconnect", async (reason) => {
    // ok: javascript-ssrf
    await fetch(reason);
  });
});

function p2GrpcFetch(call, callback) {
  // ruleid: javascript-ssrf
  axios.get(call.request.url).then((r) => callback(null, r.data));
}

// Pass 2: the parameters of a NocoBase resource action.
async function p2SendAction(ctx, next) {
  const { values } = ctx.action.params;
  // ruleid: javascript-ssrf
  ctx.body = await axios.get(values.url);
  await next();
}

async function p2JobAction(job, next) {
  // ok: javascript-ssrf
  await axios.get(job.action.params.url);
  await next();
}

// axios.getUri(config) only builds the URL (for a log line); the request is sent later.
async function p3LogTarget(ctx, next) {
  const { values } = ctx.action.params;
  const config = { url: values.url, method: "get" };
  // ok: javascript-ssrf
  const target = axios.getUri(config);
  // ruleid: javascript-ssrf
  ctx.body = await axios.request({ url: values.url });
  await next();
}

// Pass 3: undici's request imported by name.
const { request: undiciRequest, stream } = require("undici");
const { request } = require("undici");

app.get("/p3undici", async (req, res) => {
  // ruleid: javascript-ssrf
  const { body } = await request(req.query.target);
  // ok: javascript-ssrf
  await request("https://api.example.com/health");
  res.send(await body.text());
});

// Pass 3: a Next.js route handler that keeps its context object whole.
export async function GET(request, segment) {
  const { host } = await segment.params;
  // ruleid: javascript-ssrf
  const upstream = await fetch(host);
  // ok: javascript-ssrf
  const status = await fetch(segment.statusUrl);
  return new Response(await upstream.text());
}

// Pass 4: the host name resolved and its address tested, then the URL
// fetched by name: the check does not hold for the request that is sent.
const dns = require("dns");
app.post("/p4/proxy", async (req, res) => {
  const url = new URL(req.body.url);
  const { address } = await dns.promises.lookup(url.hostname);
  if (isPrivate(address)) {
    return res.sendStatus(400);
  }
  // ruleid: javascript-ssrf
  const upstream = await fetch(url.toString());
  res.send(await upstream.text());
});

// Pass 4: an agent that refuses private addresses when it connects.
const { useAgent } = require("request-filtering-agent");
app.post("/p4/proxy-agent", async (req, res) => {
  const url = req.body.url;
  // ok: javascript-ssrf
  const upstream = await fetch(url, { agent: useAgent(url) });
  // ruleid: javascript-ssrf
  const other = await fetch(url, { agent: keepAliveAgent });
  res.send(await upstream.text() + await other.text());
});
