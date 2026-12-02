// Annotated test file for javascript-llm-output-injection. Deliberately vulnerable: do not run.
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText, generateObject, streamText } from "ai";
import { openai as aiOpenai } from "@ai-sdk/openai";
import { ChatOpenAI } from "@langchain/openai";
import { exec, execFile, spawn } from "child_process";
import * as child_process from "child_process";
import vm from "vm";
import { z } from "zod";
import ollama from "ollama";

const openai = new OpenAI();
const anthropic = new Anthropic();
const llm = new ChatOpenAI({ model: "gpt-4o" });

export async function calculator(question: string) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [{ role: "user", content: `Write a JavaScript expression for: ${question}` }],
  });
  const expr = completion.choices[0].message.content;
  // ruleid: javascript-llm-output-injection
  return eval(expr);
}

export async function runCommand(task: string) {
  const msg = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 512,
    messages: [{ role: "user", content: task }],
  });
  const command = msg.content[0].type === "text" ? msg.content[0].text : "";
  // ruleid: javascript-llm-output-injection
  exec(command, (err, stdout) => console.log(stdout));
}

export async function textToSql(db, question: string) {
  const { text } = await generateText({ model: aiOpenai("gpt-4o"), prompt: `SQL for: ${question}` });
  // ruleid: javascript-llm-output-injection
  return db.query(text);
}

export async function prismaSql(prisma, question: string) {
  const { text: sql } = await generateText({ model: aiOpenai("gpt-4o"), prompt: question });
  // ruleid: javascript-llm-output-injection
  return prisma.$queryRawUnsafe(sql);
}

export async function langchainCode(question: string) {
  const res = await llm.invoke(question);
  // ruleid: javascript-llm-output-injection
  const fn = new Function("data", `return (${res.content});`);
  // ruleid: javascript-llm-output-injection
  return vm.runInNewContext(String(res.content), {});
}

export async function streamed(question: string) {
  const stream = await openai.chat.completions.create({ model: "gpt-4o", stream: true, messages: [] });
  let script = "";
  for await (const chunk of stream) {
    script += chunk.choices[0]?.delta?.content ?? "";
  }
  // ruleid: javascript-llm-output-injection
  child_process.execSync(script);
}

export async function spawnShell(question: string) {
  const r = await openai.responses.create({ model: "gpt-4.1", input: question });
  // ruleid: javascript-llm-output-injection
  spawn(r.output_text, { shell: true });
}

export async function local(question: string) {
  const out = await ollama.generate({ model: "llama3", prompt: question });
  // ruleid: javascript-llm-output-injection
  exec(`git ${out.response}`);
}

export async function structured(rows, question: string) {
  const { object } = await generateObject({
    model: aiOpenai("gpt-4o"),
    schema: z.object({ op: z.enum(["sum", "avg"]) }),
    prompt: question,
  });
  // ok: javascript-llm-output-injection
  return eval(`aggregate_${object.op}`);
}

export async function allowlisted(question: string) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [] });
  const tool = completion.choices[0].message.content.trim();
  const TOOLS = ["ls", "pwd", "date"];
  if (!TOOLS.includes(tool)) throw new Error("unexpected tool");
  // ok: javascript-llm-output-injection
  exec(tool);
}

export async function boundParams(db, question: string) {
  const { text } = await generateText({ model: aiOpenai("gpt-4o"), prompt: question });
  // ok: javascript-llm-output-injection
  return db.query("INSERT INTO answers (question, answer) VALUES ($1, $2)", [question, text]);
}

export async function argvOnly(question: string) {
  const { text } = await generateText({ model: aiOpenai("gpt-4o"), prompt: question });
  // ok: javascript-llm-output-injection
  execFile("git", ["log", "--grep", text]);
}

export async function countTokens(question: string) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [] });
  // ok: javascript-llm-output-injection
  exec("echo " + completion.choices[0].message.content.length);
}

// A messaging API with a create() method is not a model call.
export async function sms(twilio, to: string) {
  const message = await twilio.messages.create({ to, from: "+15550100", body: "hi" });
  // ok: javascript-llm-output-injection
  exec(`logger ${message.sid}`);
}

// Electron's ipcRenderer.invoke is not a model invocation.
export async function ipc(ipcRenderer) {
  const res = await ipcRenderer.invoke("get-script");
  // ok: javascript-llm-output-injection
  eval(res);
}

// A local helper named like the SDK but without a model option.
function generateTextLocal(n: number) {
  return "x".repeat(n);
}
// ok: javascript-llm-output-injection
eval(generateTextLocal(3));

// Tool arguments are chosen by the model.
import { tool } from "ai";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

export const shellTool = tool({
  description: "Run a shell command",
  inputSchema: z.object({ command: z.string() }),
  execute: async ({ command }) => {
    // ruleid: javascript-llm-output-injection
    return new Promise((resolve) => exec(command, (_e, out) => resolve(out)));
  },
});

export const queryTool = tool({
  description: "Look up an order",
  inputSchema: z.object({ id: z.string() }),
  execute: async ({ id }) => {
    // ok: javascript-llm-output-injection
    return db.query("SELECT * FROM orders WHERE id = $1", [id]);
  },
});

const mcp = new McpServer({ name: "demo", version: "1.0.0" });
mcp.tool("calc", { expr: z.string() }, async ({ expr }) => {
  // ruleid: javascript-llm-output-injection
  return { content: [{ type: "text", text: String(eval(expr)) }] };
});
