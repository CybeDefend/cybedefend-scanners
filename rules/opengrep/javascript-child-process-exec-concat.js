// Annotated test file for javascript-child-process-exec-concat. Deliberately vulnerable: do not run.
const cp = require("child_process");
const { exec, execFile, spawn } = require("child_process");
const util = require("util");
const shell = require("shelljs");
const express = require("express");
const app = express();
const execAsync = util.promisify(exec);

app.get("/ping", (req, res) => {
  const host = req.query.host;
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + host, () => res.end());
});

app.post("/archive", (req, res) => {
  const { name } = req.body;
  // ruleid: javascript-child-process-exec-concat
  const out = cp.execSync(`tar czf ${name}.tgz ${name}`);
  res.send(out);
});

app.get("/list/:dir", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  exec("ls -l " + req.params.dir, () => {});
  res.end();
});

app.get("/convert", async (req, res) => {
  const cmd = ["convert", req.query.file, "out.png"].join(" ");
  // ruleid: javascript-child-process-exec-concat
  await execAsync(cmd);
  res.end();
});

app.get("/grep", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("grep " + req.query.pattern + " /var/log/app.log", { shell: true });
  res.end();
});

app.get("/sh", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("/bin/sh", ["-c", `git log ${req.query.ref}`]);
  res.end();
});

app.get("/shelljs", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  shell.exec("git checkout " + req.header("X-Branch"));
  res.end();
});

app.get("/ping-safe", (req, res) => {
  // ok: javascript-child-process-exec-concat
  execFile("ping", ["-c", "1", req.query.host], () => res.end());
});

app.get("/spawn-safe", (req, res) => {
  // ok: javascript-child-process-exec-concat
  spawn("git", ["log", "--", req.query.ref]);
  res.end();
});

app.get("/port", (req, res) => {
  const port = parseInt(req.query.port, 10);
  // ok: javascript-child-process-exec-concat
  cp.exec("lsof -i :" + port, () => res.end());
});

app.get("/checked", (req, res) => {
  const branch = req.query.branch;
  if (!/^[A-Za-z0-9._-]+$/.test(branch)) return res.sendStatus(400);
  // ok: javascript-child-process-exec-concat
  cp.exec("git checkout " + branch, () => res.end());
});

app.get("/regex", (req, res) => {
  // ok: javascript-child-process-exec-concat
  const m = /^(\d+)$/.exec(req.query.id);
  res.json(m);
});

function constant() {
  // ok: javascript-child-process-exec-concat
  cp.exec("ls -l /tmp", () => {});
}

function fromConfig(config) {
  // ok: javascript-child-process-exec-concat
  cp.exec("pg_dump " + config.database, () => {});
}

function ping(host) {
  // todoruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + host, () => {}); // host comes from a caller: cross-function flow is not followed
}

// Next.js Server Action
async function convert(formData) {
  "use server";
  const name = formData.get("name");
  // An untyped Server Action parameter is not known to be a FormData from the client.
  // todoruleid: javascript-child-process-exec-concat
  exec(`convert uploads/${name} out.png`);
}

// AWS Lambda
exports.ping = async (event) => {
  const host = event.queryStringParameters.host;
  // ruleid: javascript-child-process-exec-concat
  return cp.execSync("ping -c 1 " + host).toString();
};

exports.pingSafe = async (event) => {
  const host = event.queryStringParameters.host;
  // ok: javascript-child-process-exec-concat
  return cp.execFileSync("ping", ["-c", "1", host]).toString();
};

// SvelteKit form action
const actions = {
  default: async ({ request }) => {
    const data = await request.formData();
    // ruleid: javascript-child-process-exec-concat
    exec("git clone " + data.get("repo"));
  },
};

// ---- Adversarial cases (evasions and their safe twins)
import { exec, execSync, spawn, execFile } from "node:child_process";
import cp from "child_process";
import * as childProcess from "child_process";
import { promisify } from "util";
import { execa, $ } from "execa";
const run = promisify(exec);
const execAsync = util.promisify(cp.exec);
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { tool, generateText, streamText } from "ai";
import { z } from "zod";
import fs from "node:fs/promises";
import path from "node:path";
import { exec, execFile } from "node:child_process";
const server = new McpServer({ name: "files", version: "1.0.0" });

app.get("/c1", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  exec("ping -c 1 " + req.query.host, (e, out) => res.send(out));
});
app.get("/c2", async (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  const { stdout } = await run(`git log ${req.query.ref}`);
  res.send(stdout);
});
app.get("/c3", async (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  const { stdout } = await execAsync(`git log ${req.query.ref}`);
  res.send(stdout);
});
app.get("/c4", (req, res) => {
  const cmd = ["convert", req.query.src, "out.png"].join(" ");
  // ruleid: javascript-child-process-exec-concat
  childProcess.execSync(cmd);
});
app.get("/c5", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("sh", ["-c", "tar xf " + req.query.f]);
});
app.get("/c6", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn(`convert ${req.query.src} out.png`, { shell: true });
});
app.get("/c7", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  cp.spawn("convert", [req.query.src], { shell: true });
});
app.get("/c8", async (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  await execa(`convert ${req.query.src} out.png`, { shell: true });
});
app.get("/c9", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("bash", ["-lc", `ls ${req.query.dir}`]);
});
app.get("/c10", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("cmd.exe", ["/c", "dir " + req.query.dir]);
});
app.get("/c11", (req, res) => {
  const opts = { shell: true };
  // ruleid: javascript-child-process-exec-concat
  spawn("ls " + req.query.dir, opts);
});
app.get("/c12", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  spawn("/bin/sh", ["-c", req.body.script]);
});
app.get("/c13", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  require("child_process").exec("nslookup " + req.query.host);
});
app.get("/c14", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  shell.exec("git clone " + req.body.url);
});
// ---- safe twins
app.get("/k0", (req, res) => {
  // ok: javascript-child-process-exec-concat
  execFile("git", ["clone", req.body.url]);
});
app.get("/k1", (req, res) => {
  // ok: javascript-child-process-exec-concat
  execFile("ping", ["-c", "1", req.query.host], (e, out) => res.send(out));
});
app.get("/k2", (req, res) => {
  // ok: javascript-child-process-exec-concat
  spawn("convert", [req.query.src, "out.png"]);
});
app.get("/k3", (req, res) => {
  // ok: javascript-child-process-exec-concat
  spawn("convert", [req.query.src, "out.png"], { shell: false });
});
app.get("/k4", (req, res) => {
  const n = parseInt(req.query.n, 10);
  // ok: javascript-child-process-exec-concat
  exec("head -n " + n + " /var/log/app.log");
});
app.get("/k5", (req, res) => {
  if (!ALLOWED_HOSTS.includes(req.query.host)) return res.sendStatus(400);
  // ok: javascript-child-process-exec-concat
  exec("ping -c 1 " + req.query.host);
});
app.get("/k6", (req, res) => {
  if (!/^[a-z0-9.-]+$/i.test(req.query.host)) return res.sendStatus(400);
  // ok: javascript-child-process-exec-concat
  exec("ping -c 1 " + req.query.host);
});
app.get("/k7", (req, res) => {
  // ok: javascript-child-process-exec-concat
  exec("ping -c 1 " + shellQuote.quote([req.query.host]));
});
app.get("/k8", async (req, res) => {
  // ok: javascript-child-process-exec-concat
  const { stdout } = await $`git log ${req.query.ref}`;
  res.send(stdout);
});
app.get("/k9", (req, res) => {
  // ok: javascript-child-process-exec-concat
  res.json(pattern.exec(req.query.s));
});
app.get("/k10", (req, res) => {
  // ok: javascript-child-process-exec-concat
  exec("ls -la /var/data", { cwd: BASE, env: { USER_ID: req.query.id } });
});
app.get("/k11", (req, res) => {
  // ok: javascript-child-process-exec-concat
  spawn("sh", ["-c", "tar xf \"$1\"", "sh", req.query.f]);
});
server.tool("git_log", { ref: z.string() }, async ({ ref }) => {
  // ruleid: javascript-child-process-exec-concat
  exec(`git log ${ref}`, (e, out) => out);
  return { content: [] };
});
server.tool("git_log_safe", { ref: z.string() }, async ({ ref }) => {
  // ok: javascript-child-process-exec-concat
  execFile("git", ["log", "--", ref]);
  return { content: [] };
});
const low = new Server({ name: "low", version: "1" }, { capabilities: { tools: {} } });
low.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "read") {
    // (other rule) mcp-tool-path-traversal
    return { content: [{ type: "text", text: await fs.readFile(args.path, "utf8") }] };
  }
  if (name === "run") {
    // ruleid: javascript-child-process-exec-concat
    exec("npm run " + args.script);
  }
  if (name === "get") {
    // (other rule) mcp-tool-ssrf
    const r = await fetch(args.url);
  }
});
export const tools = {
  readFile: tool({
    description: "read a file",
    inputSchema: z.object({ file: z.string() }),
    execute: async ({ file }) => {
      // (other rule) mcp-tool-path-traversal
      return fs.readFile(file, "utf8");
    },
  }),
  shell: tool({
    description: "run",
    parameters: z.object({ cmd: z.string() }),
    execute: async ({ cmd }) => {
      // ruleid: javascript-child-process-exec-concat
      exec(cmd);
    },
  }),
};

// exec taken out of the module in one assignment
const runShell = require("child_process").exec;
app.post("/r5/ping", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  runShell("ping -c 2 " + req.body.address, (err, stdout) => res.send(stdout));
});
app.post("/r5/ping-fixed", (req, res) => {
  // ok: javascript-child-process-exec-concat
  runShell("ping -c 2 127.0.0.1", (err, stdout) => res.send(stdout));
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + v);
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
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + v);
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
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + pv);
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + r.query.v);
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + v);
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + err.body);
});

function p2Worker(job, done, res) {
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + job.body);
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + body.v);
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + v);
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + req.path);
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + chunk.toString());
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + it.v);
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + it);
  });
});

// Pass 2: a message received on a socket, the request of a gRPC call.
wss.on("connection", (ws) => {
  ws.on("message", (data) => {
    const m = JSON.parse(data);
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + m.v);
  });
  ws.on("close", (code) => {
    // ok: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + code);
  });
});

io.on("connection", (socket) => {
  socket.on("join", async (room, ack) => {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("ping -c 1 " + room);
  });
});

// any emitter is not a socket
jobs.on("message", (m) => {
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + m);
});

function p2GrpcGet(call, callback) {
  // ruleid: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + call.request.name);
}

function p2Phone(call, number) {
  // ok: javascript-child-process-exec-concat
  cp.exec("ping -c 1 " + call.request.name);
}

// Pass 3: an MCP tool whose handler is followed by an options argument.
server.tool(
  "p3_inspect_ui",
  P3DumpSchema.shape,
  async (args, _extra) => {
    // ruleid: javascript-child-process-exec-concat
    await run(`adb -s ${args.device} shell uiautomator dump ${args.outputPath}`);
    // ok: javascript-child-process-exec-concat
    await run("adb devices -l");
    return { content: [] };
  },
  { description: "Dump the UI hierarchy" }
);

// A TypeScript type guard checks the shape of the arguments, not their content.
server.setRequestHandler(CallToolRequestSchema, async (request) => {
  if (!isSearchUsernameArgs(request.params.arguments)) {
    throw new Error("Invalid arguments");
  }
  const { username } = request.params.arguments;
  // ruleid: javascript-child-process-exec-concat
  await execAsync(`docker run --rm maigret ${username}`);
  if (!isValidUsername(username)) {
    throw new Error("Invalid username");
  }
  // ok: javascript-child-process-exec-concat
  await execAsync(`docker run --rm maigret ${username}`);
});

// A for...of loop that destructures each element: Opengrep does not see the
// names it declares (they resolve as globals of the file), so the element is
// not followed. A propagator to those names was tried and leaks the taint to
// every other use of the same name in the file.
app.get("/p3entries", (req, res) => {
  for (const [opt, val] of Object.entries(req.query)) {
    // todoruleid: javascript-child-process-exec-concat
    cp.exec("echo " + opt + val);
  }
  for (const entry of Object.entries(req.query)) {
    // ruleid: javascript-child-process-exec-concat
    cp.exec("echo " + entry[0]);
  }
});

// Pass 3: exec imported under another name.
import { execSync as runSync } from "node:child_process";

app.get("/p3alias", (req, res) => {
  // ruleid: javascript-child-process-exec-concat
  runSync("ls " + req.query.dir);
  // ok: javascript-child-process-exec-concat
  runSync("ls /tmp");
});

// Pass 3: a shell argv built in place for node-pty.
const pty = require("node-pty");
wss.on("connection", (ws) => {
  ws.on("message", (message) => {
    const data = JSON.parse(message);
    const shellCommand = `cd "${data.projectPath}" && codex`;
    // ruleid: javascript-child-process-exec-concat
    const shellArgs = process.platform === "win32" ? ["-Command", shellCommand] : ["-c", shellCommand];
    pty.spawn(process.env.SHELL || "bash", shellArgs, { cwd: process.cwd() });
    // ok: javascript-child-process-exec-concat
    pty.spawn("bash", ["-c", "codex --version"], {});
    // ok: javascript-child-process-exec-concat
    pty.spawn("git", ["clone", data.repo], {});
  });
});
