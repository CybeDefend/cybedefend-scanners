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
