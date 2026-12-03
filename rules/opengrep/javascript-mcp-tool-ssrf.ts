// Annotated test file for javascript-mcp-tool-ssrf. Deliberately vulnerable: do not run.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import axios from "axios";
import https from "https";
import { tool } from "ai";
import { z } from "zod";

const server = new McpServer({ name: "web", version: "1.0.0" });
const NWS_API_BASE = "https://api.weather.gov";
const ALLOWED_HOSTS = ["docs.example.com"];

server.tool("fetch", { url: z.string().url() }, async ({ url }) => {
  // ruleid: javascript-mcp-tool-ssrf
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.registerTool(
  "post_webhook",
  { description: "Call a webhook", inputSchema: { endpoint: z.string(), body: z.string() } },
  async ({ endpoint, body }) => {
    // ruleid: javascript-mcp-tool-ssrf
    await axios.post(endpoint, body);
    return { content: [{ type: "text", text: "sent" }] };
  },
);

const lowLevel = new Server({ name: "web", version: "1.0.0" }, { capabilities: { tools: {} } });
lowLevel.setRequestHandler(CallToolRequestSchema, async (request) => {
  const args = request.params.arguments as { host: string };
  // ruleid: javascript-mcp-tool-ssrf
  https.get(`https://${args.host}/status`, (r) => r.resume());
  // Destructuring through a cast to an object type loses the taint.
  const { host } = request.params.arguments as { host: string };
  // todoruleid: javascript-mcp-tool-ssrf
  https.get(`https://${host}/health`, (r) => r.resume());
  return { content: [] };
});

export const browse = tool({
  description: "Download a page",
  inputSchema: z.object({ link: z.string() }),
  execute: async ({ link }) => {
    // ruleid: javascript-mcp-tool-ssrf
    const { data } = await axios({ method: "get", url: link });
    return data;
  },
});

server.tool("forecast", { lat: z.string(), lon: z.string() }, async ({ lat, lon }) => {
  // The host is fixed: the arguments fill the path.
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch(`${NWS_API_BASE}/points/${lat},${lon}`);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("alerts", { state: z.string() }, async ({ state }) => {
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch(`https://api.weather.gov/alerts?area=${state}`);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("checked", { url: z.string() }, async ({ url }) => {
  if (!ALLOWED_HOSTS.includes(new URL(url).hostname)) throw new Error("host not allowed");
  // todook: javascript-mcp-tool-ssrf
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("validated", { url: z.string() }, async ({ url }) => {
  assertSafeUrl(url);
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch(url);
  return { content: [{ type: "text", text: await res.text() }] };
});

const SOURCES: Record<string, string> = { docs: "https://docs.example.com/feed", blog: "https://blog.example.com/feed" };
server.tool("feed", { source: z.enum(["docs", "blog"]) }, async ({ source }) => {
  // A lookup in a fixed table: the argument only picks a key.
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch(SOURCES[source]);
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("search", { q: z.string() }, async ({ q }) => {
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch("https://api.example.com/search?q=" + encodeURIComponent(q));
  return { content: [{ type: "text", text: await res.text() }] };
});

export async function notATool(url: string) {
  // ok: javascript-mcp-tool-ssrf
  return fetch(url);
}

const apiUrl = process.env.API_URL;
server.tool("rest", { path: z.string() }, async ({ path }) => {
  // Only the path and the query of the argument are kept, after a fixed base.
  const { pathname, search } = new URL(path, "http://placeholder/");
  // ok: javascript-mcp-tool-ssrf
  const res = await fetch(new URL(`${apiUrl}${pathname}${search}`));
  return { content: [{ type: "text", text: await res.text() }] };
});

server.tool("rest2", { path: z.string() }, async ({ path }) => {
  // The argument can start with "@evil.example" and replace the host.
  // ruleid: javascript-mcp-tool-ssrf
  const res = await fetch(`${apiUrl}${path}`);
  return { content: [{ type: "text", text: await res.text() }] };
});

// ---- Adversarial cases (evasions and their safe twins)
import { tool, generateText, streamText } from "ai";
import fs from "node:fs/promises";
import path from "node:path";
import { exec, execFile } from "node:child_process";
const server = new McpServer({ name: "files", version: "1.0.0" });
import path from "path";

server.tool("fetch_url", { url: z.string().url() }, async ({ url }) => {
  // ruleid: javascript-mcp-tool-ssrf
  const r = await fetch(url);
  return { content: [{ type: "text", text: await r.text() }] };
});
const low = new Server({ name: "low", version: "1" }, { capabilities: { tools: {} } });
low.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "read") {
    // (other rule) mcp-tool-path-traversal
    return { content: [{ type: "text", text: await fs.readFile(args.path, "utf8") }] };
  }
  if (name === "run") {
    // (other rule) child-process-exec-concat
    exec("npm run " + args.script);
  }
  if (name === "get") {
    // ruleid: javascript-mcp-tool-ssrf
    const r = await fetch(args.url);
  }
});
export const c = tool({
  description: "fetch",
  inputSchema: z.object({ url: z.string() }),
  execute: async ({ url, method }) => {
    log("fetching", url);
    // ruleid: javascript-mcp-tool-ssrf
    const r = await fetch(url);
    return r.text();
  },
});

// a host allowlist checked on the parsed URL
server.tool("fetch_allowed", { url: z.string().url() }, async ({ url }) => {
  const target = new URL(url);
  if (!ALLOWED_HOSTS.has(target.hostname)) throw new Error("host not allowed");
  // ok: javascript-mcp-tool-ssrf
  const r = await fetch(target);
  return { content: [{ type: "text", text: await r.text() }] };
});

