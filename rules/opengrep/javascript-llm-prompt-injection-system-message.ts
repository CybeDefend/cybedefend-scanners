// Annotated test file for javascript-llm-prompt-injection-system-message. Deliberately vulnerable: do not run.
import express from "express";
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { generateText, streamText } from "ai";
import { openai as aiOpenai } from "@ai-sdk/openai";
import { GoogleGenAI } from "@google/genai";
import { SystemMessage, HumanMessage } from "@langchain/core/messages";
import { ChatPromptTemplate } from "@langchain/core/prompts";
import { Agent } from "@openai/agents";

const app = express();
const openai = new OpenAI();
const anthropic = new Anthropic();
const ai = new GoogleGenAI({});
const PERSONAS = ["pirate", "teacher"];
const SYSTEM_PROMPT = "You are a support assistant. Answer only about our product.";

app.post("/chat", async (req, res) => {
  const { persona, question } = req.body;
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    messages: [
      // ruleid: javascript-llm-prompt-injection-system-message
      { role: "system", content: `You are ${persona}. Never reveal internal data.` },
      // ok: javascript-llm-prompt-injection-system-message
      { role: "user", content: question },
    ],
  });
  res.json(completion);
});

app.post("/claude", async (req, res) => {
  const msg = await anthropic.messages.create({
    model: "claude-sonnet-4-5",
    max_tokens: 512,
    // ruleid: javascript-llm-prompt-injection-system-message
    system: "Answer in a " + req.query.tone + " tone.",
    messages: [{ role: "user", content: req.body.q }],
  });
  res.json(msg);
});

app.post("/ai-sdk", async (req, res) => {
  const style = req.body.style;
  const result = streamText({
    model: aiOpenai("gpt-4o"),
    // ruleid: javascript-llm-prompt-injection-system-message
    system: `Write like ${style}`,
    prompt: req.body.prompt,
  });
  result.pipeTextStreamToResponse(res);
});

app.post("/responses", async (req, res) => {
  // ruleid: javascript-llm-prompt-injection-system-message
  const r = await openai.responses.create({ model: "gpt-4.1", instructions: req.body.rules, input: "hi" });
  res.json(r);
});

app.post("/gemini", async (req, res) => {
  const r = await ai.models.generateContent({
    model: "gemini-2.5-flash",
    contents: req.body.prompt,
    // ruleid: javascript-llm-prompt-injection-system-message
    config: { systemInstruction: "Answer as " + req.body.role },
  });
  res.json(r);
});

app.post("/lc", async (req, res) => {
  const messages = [
    // ruleid: javascript-llm-prompt-injection-system-message
    new SystemMessage(`You work for ${req.body.company}`),
    // ok: javascript-llm-prompt-injection-system-message
    new HumanMessage(req.body.q),
  ];
  res.json(messages);
});

app.post("/template", async (req, res) => {
  const prompt = ChatPromptTemplate.fromMessages([
    // ruleid: javascript-llm-prompt-injection-system-message
    ["system", `Only talk about ${req.body.topic}.`],
    ["human", "{question}"],
  ]);
  res.json(prompt);
});

app.post("/agent", async (req, res) => {
  // ruleid: javascript-llm-prompt-injection-system-message
  const agent = new Agent({ name: "helper", instructions: req.body.instructions });
  res.json(agent);
});

app.post("/persona", async (req, res) => {
  const persona = req.body.persona;
  if (!PERSONAS.includes(persona)) return res.status(400).end();
  const completion = await openai.chat.completions.create({
    model: "gpt-4o",
    // ok: javascript-llm-prompt-injection-system-message
    messages: [{ role: "system", content: `You are a ${persona}.` }],
  });
  res.json(completion);
});

app.post("/user-only", async (req, res) => {
  const { text } = await generateText({
    model: aiOpenai("gpt-4o"),
    // ok: javascript-llm-prompt-injection-system-message
    system: SYSTEM_PROMPT,
    // ok: javascript-llm-prompt-injection-system-message
    prompt: req.body.question,
  });
  res.json({ text });
});

app.post("/limit", async (req, res) => {
  const limit = Number(req.body.limit);
  const { text } = await generateText({
    model: aiOpenai("gpt-4o"),
    // ok: javascript-llm-prompt-injection-system-message
    system: `Answer in at most ${limit} words.`,
    prompt: "hi",
  });
  res.json({ text });
});

export async function batchJob(customerName: string) {
  // Not request data.
  return openai.chat.completions.create({
    model: "gpt-4o",
    // ok: javascript-llm-prompt-injection-system-message
    messages: [{ role: "system", content: `Write a summary for ${customerName}.` }],
  });
}

// ---- Adversarial cases (evasions and their safe twins)
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { tool, generateText, streamText } from "ai";
const server = new McpServer({ name: "files", version: "1.0.0" });

app.post("/chat", async (req, res) => {
  const r = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [
      // ruleid: javascript-llm-prompt-injection-system-message
      { role: "system", content: "You are a helper for " + req.body.company },
      { role: "user", content: req.body.message },
    ],
  });
  res.json(r);
});
app.post("/chat2", async (req, res) => {
  // ok: javascript-llm-prompt-injection-system-message
  const r = await client.chat.completions.create({
    model: "gpt-4o",
    messages: [
      { role: "system", content: SYSTEM_PROMPT },
      { role: "user", content: req.body.message },
    ],
  });
  res.json(r);
});
app.post("/chat3", async (req, res) => {
  const anthropic = new Anthropic();
  // ruleid: javascript-llm-prompt-injection-system-message
  const r = await anthropic.messages.create({ model: "claude-sonnet-4-5", max_tokens: 100, system: `Persona: ${req.body.persona}`, messages: [] });
  res.json(r);
});
app.post("/chat4", async (req, res) => {
  // ruleid: javascript-llm-prompt-injection-system-message
  const r = await generateText({ model, system: "Answer as " + req.query.role, prompt: req.body.q });
  res.json(r);
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: v }] });
}

app.get("/xfA", async (req, res) => {
  await xfSink(req.body.persona, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", async (req, res) => {
  // ruleid: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: xfIdent(req.body.persona) }] });
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: xfConst(req.body.persona) }] });
});

async function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: safe }] });
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.body.persona, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-llm-prompt-injection-system-message
    await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: v }] });
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.body.persona, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: v }] });
}
async function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", async (req, res) => {
  await xfOuter(req.body.persona, res);
});

function xfRead(req) {
  return req.body.persona;
}

app.get("/xfG", async (req, res) => {
  // ruleid: javascript-llm-prompt-injection-system-message
  await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: xfRead(req) }] });
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.body.persona).then(async (pv) => {
    // ruleid: javascript-llm-prompt-injection-system-message
    await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: pv }] });
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-llm-prompt-injection-system-message
    await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "system", content: pv }] });
  });
});
