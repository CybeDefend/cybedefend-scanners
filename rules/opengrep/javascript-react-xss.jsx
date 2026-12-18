// Annotated test file for javascript-react-xss. Deliberately vulnerable: do not run.
import React from "react";
import DOMPurify from "dompurify";
import { useSearchParams, useParams } from "react-router-dom";
import { useRouter } from "next/router";

export function Preview() {
  const [params] = useSearchParams();
  const html = params.get("html");
  // ruleid: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: html }} />;
}

export function Banner() {
  const router = useRouter();
  const { msg } = router.query;
  // ruleid: javascript-react-xss
  return <div className="banner" dangerouslySetInnerHTML={{ __html: `<b>${msg}</b>` }} />;
}

export function Back() {
  const next = new URLSearchParams(window.location.search).get("next");
  // ruleid: javascript-react-xss
  return <a href={next}>Back</a>;
}

export function Embed() {
  const { url } = useParams();
  // ruleid: javascript-react-xss
  return <iframe title="embed" src={url} />;
}

export function Hash() {
  // ruleid: javascript-react-xss
  return React.createElement("div", { dangerouslySetInnerHTML: { __html: location.hash } });
}

export function PreviewSafe() {
  const [params] = useSearchParams();
  // ok: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(params.get("html")) }} />;
}

export function Text() {
  const [params] = useSearchParams();
  // ok: javascript-react-xss
  return <div>{params.get("html")}</div>;
}

export function Local() {
  const { id } = useParams();
  // ok: javascript-react-xss
  return <a href={`/orders/${id}`}>Order</a>;
}

export function Checked() {
  const next = new URLSearchParams(window.location.search).get("next");
  if (!/^\/[a-z]/.test(next)) return null;
  // ok: javascript-react-xss
  return <a href={next}>Back</a>;
}

export function Article({ article }) {
  // ok: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: article.bodyHtml }} />;
}

export function Img() {
  const [params] = useSearchParams();
  // ok: javascript-react-xss
  return <img alt="" src={params.get("avatar")} />;
}

export function Json() {
  // ok: javascript-react-xss
  return <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(SCHEMA) }} />;
}

// ---- Adversarial cases (evasions and their safe twins)
import { marked } from "marked";

// A component's props are not a source: the rule needs a value read from the
// URL, and what the parent passes is not visible here (same as Article above).
export function Comment({ html, text, user }) {
  return (
    <div>
      {/* ok: javascript-react-xss */}
      <div dangerouslySetInnerHTML={{ __html: html }} />
      {/* ok: javascript-react-xss */}
      <div dangerouslySetInnerHTML={{ __html: marked(text) }} />
      {/* ok: javascript-react-xss */}
      <div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />
      {/* ok: javascript-react-xss */}
      <div dangerouslySetInnerHTML={{ __html: "<b>static</b>" }} />
      {/* ok: javascript-react-xss */}
      <div>{text}</div>
      {/* ok: javascript-react-xss */}
      <a href={user.website}>site</a>
      {/* ok: javascript-react-xss */}
      <a href={`/users/${user.id}`}>profile</a>
      {/* ok: javascript-react-xss */}
      <a href="https://example.com">x</a>
    </div>
  );
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, el) {
  // ruleid: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: v }} />;
}

export function XfViewA() {
  const [params] = useSearchParams();
  return xfSink(params.get("html"), el);
}

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

export function XfViewB() {
  const [params] = useSearchParams();
  // ruleid: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: xfIdent(params.get("html")) }} />;
}

export function XfViewC() {
  const [params] = useSearchParams();
  // ok: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: xfConst(params.get("html")) }} />;
}

function xfClean(v, el) {
  const safe = parseInt(v, 10);
  // ok: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: safe }} />;
}

export function XfViewD() {
  const [params] = useSearchParams();
  return xfClean(params.get("html"), el);
}

class XfRunner {
  run(v, el) {
    // ruleid: javascript-react-xss
    return <div dangerouslySetInnerHTML={{ __html: v }} />;
  }
}
const xfRunner = new XfRunner();

export function XfViewE() {
  const [params] = useSearchParams();
  return xfRunner.run(params.get("html"), el);
}

function xfInner(v, el) {
  // ruleid: javascript-react-xss
  return <div dangerouslySetInnerHTML={{ __html: v }} />;
}
function xfOuter(v, el) {
  return xfInner(v, el);
}

export function XfViewF() {
  const [params] = useSearchParams();
  return xfOuter(params.get("html"), el);
}
