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
