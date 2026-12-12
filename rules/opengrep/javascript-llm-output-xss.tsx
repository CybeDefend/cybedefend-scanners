// Annotated test file for javascript-llm-output-xss. Deliberately vulnerable: do not run.
import OpenAI from "openai";
import { useChat, useCompletion } from "@ai-sdk/react";
import { marked } from "marked";
import DOMPurify from "dompurify";

const openai = new OpenAI({ dangerouslyAllowBrowser: false });

export async function renderSummary(el: HTMLElement, text: string) {
  const completion = await openai.chat.completions.create({
    model: "gpt-4o-mini",
    messages: [{ role: "user", content: `Summarise: ${text}` }],
  });
  const answer = completion.choices[0].message.content;
  // ruleid: javascript-llm-output-xss
  el.innerHTML = marked.parse(answer);
}

export async function renderRaw(el: HTMLElement, text: string) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  // ruleid: javascript-llm-output-xss
  el.insertAdjacentHTML("beforeend", `<p>${completion.choices[0].message.content}</p>`);
}

export async function renderSafe(el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  const answer = completion.choices[0].message.content;
  // ok: javascript-llm-output-xss
  el.innerHTML = DOMPurify.sanitize(marked.parse(answer));
}

export async function renderText(el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  // ok: javascript-llm-output-xss
  el.textContent = completion.choices[0].message.content;
}

export async function renderCount(el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o-mini", messages: [] });
  // ok: javascript-llm-output-xss
  el.innerHTML = `<b>${completion.choices[0].message.content.length}</b> characters`;
}

export function Completion() {
  const { completion, complete } = useCompletion({ api: "/api/completion" });
  // ruleid: javascript-llm-output-xss
  return <div dangerouslySetInnerHTML={{ __html: completion }} />;
}

export function Completion2() {
  const { completion } = useCompletion({ api: "/api/completion" });
  // ok: javascript-llm-output-xss
  return <div>{completion}</div>;
}

export function Chat() {
  const { messages } = useChat();
  const last = messages[messages.length - 1];
  // ruleid: javascript-llm-output-xss
  return <div dangerouslySetInnerHTML={{ __html: marked.parse(last.content) }} />;
}

export function ChatSafe() {
  const { messages } = useChat();
  const last = messages[messages.length - 1];
  // ok: javascript-llm-output-xss
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(last.content)) }} />;
}

export function Static({ html }: { html: string }) {
  // ok: javascript-llm-output-xss
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, el) {
  // ruleid: javascript-llm-output-xss
  el.innerHTML = v;
}

export async function xfLlmA(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  xfSink(out, el);
}

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

export async function xfLlmB(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  // ruleid: javascript-llm-output-xss
  el.innerHTML = xfIdent(out);
}

export async function xfLlmC(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  // ok: javascript-llm-output-xss
  el.innerHTML = xfConst(out);
}

function xfClean(v, el) {
  const safe = DOMPurify.sanitize(v);
  // ok: javascript-llm-output-xss
  el.innerHTML = safe;
}

export async function xfLlmD(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  xfClean(out, el);
}

class XfRunner {
  run(v, el) {
    // ruleid: javascript-llm-output-xss
    el.innerHTML = v;
  }
}
const xfRunner = new XfRunner();

export async function xfLlmE(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  xfRunner.run(out, el);
}

function xfInner(v, el) {
  // ruleid: javascript-llm-output-xss
  el.innerHTML = v;
}
function xfOuter(v, el) {
  return xfInner(v, el);
}

export async function xfLlmF(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  xfOuter(out, el);
}

async function xfLoad(v) {
  return v;
}

export async function xfLlmP(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  xfLoad(out).then((pv) => {
    // ruleid: javascript-llm-output-xss
    el.innerHTML = pv;
  });
}

export async function xfLlmQ(task: string, el: HTMLElement) {
  const completion = await openai.chat.completions.create({ model: "gpt-4o", messages: [{ role: "user", content: task }] });
  const out = completion.choices[0].message.content;
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-llm-output-xss
    el.innerHTML = pv;
  });
}
