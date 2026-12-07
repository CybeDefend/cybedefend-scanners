// Annotated test file for javascript-llm-hardcoded-api-key. Deliberately vulnerable: do not run.
// The key-shaped strings below are synthetic and belong to no account.
import OpenAI from "openai";
import Anthropic from "@anthropic-ai/sdk";
import { createOpenAI } from "@ai-sdk/openai";
import { ChatOpenAI } from "@langchain/openai";
import { GoogleGenerativeAI } from "@google/generative-ai";
import Groq from "groq-sdk";

// ruleid: javascript-llm-hardcoded-api-key
const openai = new OpenAI({ apiKey: "sk-proj-AbCdEfGhIjKlMnOpQrStUvWx0123" });

// ruleid: javascript-llm-hardcoded-api-key
const anthropic = new Anthropic({ apiKey: "sk-ant-AbCdEfGhIjKlMnOpQrStUvWx0123", maxRetries: 2 });

// ruleid: javascript-llm-hardcoded-api-key
const provider = createOpenAI({ apiKey: "sk-or-v1-AbCdEfGhIjKlMnOpQrStUvWx0123", baseURL: "https://openrouter.ai/api/v1" });

// ruleid: javascript-llm-hardcoded-api-key
const chat = new ChatOpenAI({ model: "gpt-4o", openAIApiKey: "sk-AbCdEfGhIjKlMnOpQrStUvWx0123AbCd" });

// ruleid: javascript-llm-hardcoded-api-key
const gemini = new GoogleGenerativeAI("AIzaAbCdEfGhIjKlMnOpQrStUvWx0123456");

// ruleid: javascript-llm-hardcoded-api-key
const groq = new Groq({ apiKey: "gsk_AbCdEfGhIjKlMnOpQrStUvWx0123" });

// ruleid: javascript-llm-hardcoded-api-key
const browserClient = new OpenAI({ apiKey: process.env.NEXT_PUBLIC_OPENAI_API_KEY, dangerouslyAllowBrowser: true });

// ruleid: javascript-llm-hardcoded-api-key
const viteClient = new OpenAI({ dangerouslyAllowBrowser: true, apiKey: import.meta.env.VITE_OPENAI_KEY });

// ok: javascript-llm-hardcoded-api-key
const fromEnv = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });

// ok: javascript-llm-hardcoded-api-key
const local = new OpenAI({ apiKey: "ollama", baseURL: "http://localhost:11434/v1" });

// ok: javascript-llm-hardcoded-api-key
const placeholder = new OpenAI({ apiKey: "sk-your-api-key-goes-here-xxxxxxxxxx" });

// ok: javascript-llm-hardcoded-api-key
const docs = new Anthropic({ apiKey: "sk-ant-..." });

// A user-supplied key in a bring-your-own-key client stays in that user's browser.
export function byok(userKey: string) {
  // ok: javascript-llm-hardcoded-api-key
  return new OpenAI({ apiKey: userKey, dangerouslyAllowBrowser: true });
}

// ok: javascript-llm-hardcoded-api-key
const serverOnly = new OpenAI({ apiKey: process.env.OPENAI_API_KEY, dangerouslyAllowBrowser: true });

// A test assertion on a configuration object is not a client.
// ok: javascript-llm-hardcoded-api-key
expect(result.llmConfig).toMatchObject({ apiKey: "sk-ant-AbCdEfGhIjKlMnOpQrStUvWx0123", model: "claude" });

// ---- Adversarial cases (evasions and their safe twins)
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
const server = new McpServer({ name: "files", version: "1.0.0" });

// ruleid: javascript-llm-hardcoded-api-key
const c2 = new OpenAI({ apiKey: "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH" });
// ok: javascript-llm-hardcoded-api-key
const c3 = new OpenAI({ apiKey: config.openaiKey });
