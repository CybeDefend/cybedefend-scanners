// Annotated test file for javascript-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import fs from "fs/promises";
import * as fsSync from "fs";
import { readFile, writeFile } from "node:fs/promises";
import path from "path";
import { tool } from "ai";
import { z } from "zod";

const server = new McpServer({ name: "files", version: "1.0.0" });
const ROOT = path.resolve("/srv/workspace");
const ALLOWED_FILES = new Set(["README.md", "CHANGELOG.md"]);

server.tool("read_file", { path: z.string() }, async ({ path: p }) => {
  // ruleid: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(p, "utf-8");
  return { content: [{ type: "text", text }] };
});

server.registerTool(
  "write_file",
  { description: "Write a file", inputSchema: { file: z.string(), content: z.string() } },
  async ({ file, content }) => {
    const target = path.join(ROOT, file);
    // ruleid: javascript-mcp-tool-path-traversal
    await writeFile(target, content);
    return { content: [{ type: "text", text: "ok" }] };
  },
);

const lowLevel = new Server({ name: "files", version: "1.0.0" }, { capabilities: { tools: {} } });
lowLevel.setRequestHandler(CallToolRequestSchema, async (request) => {
  const args = request.params.arguments as { path: string };
  if (request.params.name === "delete_file") {
    // ruleid: javascript-mcp-tool-path-traversal
    await fs.rm(args.path, { recursive: true });
  }
  if (request.params.name === "list") {
    // ruleid: javascript-mcp-tool-path-traversal
    const entries = fsSync.readdirSync(`${ROOT}/${args.path}`);
    return { content: [{ type: "text", text: entries.join("\n") }] };
  }
  return { content: [] };
});

export const catTool = tool({
  description: "Read a file",
  inputSchema: z.object({ filename: z.string() }),
  execute: async ({ filename }) => {
    // ruleid: javascript-mcp-tool-path-traversal
    return readFile(filename, "utf-8");
  },
});

server.tool("move", { from: z.string(), to: z.string() }, async ({ from, to }) => {
  // ruleid: javascript-mcp-tool-path-traversal
  await fs.rename("/srv/inbox/a.txt", to);
  return { content: [] };
});

server.tool("read_confined", { file: z.string() }, async ({ file }) => {
  const resolved = path.resolve(ROOT, file);
  if (!resolved.startsWith(ROOT + path.sep)) {
    throw new Error("Access denied: outside the workspace");
  }
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(resolved, "utf-8");
  return { content: [{ type: "text", text }] };
});

server.tool("read_validated", { file: z.string() }, async ({ file }) => {
  const validPath = await validatePath(file);
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(validPath, "utf-8");
  return { content: [{ type: "text", text }] };
});

server.tool("read_basename", { file: z.string() }, async ({ file }) => {
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(path.join(ROOT, path.basename(file)), "utf-8");
  return { content: [{ type: "text", text }] };
});

server.tool("read_known", { file: z.string() }, async ({ file }) => {
  if (!ALLOWED_FILES.has(file)) throw new Error("unknown file");
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(path.join(ROOT, file), "utf-8");
  return { content: [{ type: "text", text }] };
});

server.tool("page", { n: z.number() }, async ({ n }) => {
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(`${ROOT}/page-${Number(n)}.md`, "utf-8");
  return { content: [{ type: "text", text }] };
});

server.tool("fixed", {}, async () => {
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(path.join(ROOT, "README.md"), "utf-8");
  return { content: [{ type: "text", text }] };
});

export async function notATool(p: string) {
  // ok: javascript-mcp-tool-path-traversal
  return fs.readFile(p, "utf-8");
}

// ---- Adversarial cases (evasions and their safe twins)
import { tool, generateText, streamText } from "ai";
import fs from "node:fs/promises";
import path from "node:path";
import { exec, execFile } from "node:child_process";
import { DynamicStructuredTool } from "@langchain/core/tools";

server.tool("read_file", { path: z.string() }, async ({ path: p }) => {
  // ruleid: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(p, "utf8");
  return { content: [{ type: "text", text }] };
});
server.registerTool("write_note", { inputSchema: { name: z.string(), body: z.string() } }, async ({ name, body }) => {
  // ruleid: javascript-mcp-tool-path-traversal
  await fs.writeFile(path.join(NOTES_DIR, name), body);
  return { content: [] };
});
server.tool("read_safe", { name: z.string() }, async ({ name }) => {
  const full = path.resolve(ROOT, name);
  if (!full.startsWith(ROOT + path.sep)) throw new Error("outside root");
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(full, "utf8");
  return { content: [{ type: "text", text }] };
});
const low = new Server({ name: "low", version: "1" }, { capabilities: { tools: {} } });
low.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;
  if (name === "read") {
    // ruleid: javascript-mcp-tool-path-traversal
    return { content: [{ type: "text", text: await fs.readFile(args.path, "utf8") }] };
  }
  if (name === "run") {
    // (other rule) child-process-exec-concat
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
      // ruleid: javascript-mcp-tool-path-traversal
      return fs.readFile(file, "utf8");
    },
  }),
  shell: tool({
    description: "run",
    parameters: z.object({ cmd: z.string() }),
    execute: async ({ cmd }) => {
      // (other rule) child-process-exec-concat
      exec(cmd);
    },
  }),
};
export const a = tool({
  description: "read",
  inputSchema: z.object({ file: z.string() }),
  execute: async ({ file, encoding }) => {
    log("reading", file);
    // ruleid: javascript-mcp-tool-path-traversal
    const text = await fs.readFile(file, "utf8");
    return text;
  },
});
export const b = new DynamicStructuredTool({
  name: "read",
  schema: z.object({ file: z.string() }),
  func: async ({ file }) => {
    log("reading", file);
    // ruleid: javascript-mcp-tool-path-traversal
    const text = await fs.readFile(file, "utf8");
    return text;
  },
});
server.tool("read2", { p: z.string() }, async ({ p, enc }) => {
  log(p);
  // ruleid: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(p, "utf8");
  return { content: [{ type: "text", text }] };
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, srv) {
  // ruleid: javascript-mcp-tool-path-traversal
  await fs.readFile(v, "utf-8");
}

server.tool("xf_A", { p: z.string() }, async ({ p }) => {
  await xfSink(p, srv);
  return { content: [] };
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

server.tool("xf_B", { p: z.string() }, async ({ p }) => {
  // ruleid: javascript-mcp-tool-path-traversal
  await fs.readFile(xfIdent(p), "utf-8");
  return { content: [] };
});

server.tool("xf_C", { p: z.string() }, async ({ p }) => {
  // ok: javascript-mcp-tool-path-traversal
  await fs.readFile(xfConst(p), "utf-8");
  return { content: [] };
});

async function xfClean(v, srv) {
  const safe = parseInt(v, 10);
  // ok: javascript-mcp-tool-path-traversal
  await fs.readFile(safe, "utf-8");
}

server.tool("xf_D", { p: z.string() }, async ({ p }) => {
  await xfClean(p, srv);
  return { content: [] };
});

class XfRunner {
  async run(v, srv) {
    // ruleid: javascript-mcp-tool-path-traversal
    await fs.readFile(v, "utf-8");
  }
}
const xfRunner = new XfRunner();

server.tool("xf_E", { p: z.string() }, async ({ p }) => {
  await xfRunner.run(p, srv);
  return { content: [] };
});

async function xfInner(v, srv) {
  // ruleid: javascript-mcp-tool-path-traversal
  await fs.readFile(v, "utf-8");
}
async function xfOuter(v, srv) {
  return xfInner(v, srv);
}

server.tool("xf_F", { p: z.string() }, async ({ p }) => {
  await xfOuter(p, srv);
  return { content: [] };
});

async function xfLoad(v) {
  return v;
}

server.tool("xf_P", { p: z.string() }, async ({ p }) => {
  xfLoad(p).then(async (pv) => {
    // ruleid: javascript-mcp-tool-path-traversal
    await fs.readFile(pv, "utf-8");
  });
  return { content: [] };
});

server.tool("xf_Q", { p: z.string() }, async ({ p }) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-mcp-tool-path-traversal
    await fs.readFile(pv, "utf-8");
  });
  return { content: [] };
});

// Pass 2: a handler declared apart from its registration, typed with the SDK's
// callback type.
export const p2ReadReport: ToolCallback<{ params: typeof readReportSchema }> = async (args) => {
  const { outputDir } = args.params ?? {};
  // ruleid: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(outputDir, "utf-8");
  return { content: [{ type: "text", text }] };
};

// an ordinary callback type is not a tool handler
export const p2OnReady: ReadyCallback<{ dir: string }> = async (args) => {
  // ok: javascript-mcp-tool-path-traversal
  const text = await fs.readFile(args.dir, "utf-8");
  return text;
};
