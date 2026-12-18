// Annotated test file for javascript-browser-open-redirect. Deliberately vulnerable: do not run.

function afterLogin() {
  const next = new URLSearchParams(window.location.search).get("next");
  // ruleid: javascript-browser-open-redirect
  window.location.href = next;
}

function fromHash() {
  // ruleid: javascript-browser-open-redirect
  location.assign(location.hash.substring(1));
}

function popup() {
  const target = new URL(document.URL).searchParams.get("u");
  // ruleid: javascript-browser-open-redirect
  window.open(target, "_blank");
}

window.addEventListener("message", (e) => {
  // ruleid: javascript-browser-open-redirect
  window.location = e.data.redirect;
});

function replace() {
  const params = new URLSearchParams(location.search);
  // ruleid: javascript-browser-open-redirect
  location.replace("https://" + params.get("host") + "/dashboard");
}

function localOnly() {
  const next = new URLSearchParams(location.search).get("next");
  if (!next.startsWith("/") || next.startsWith("//")) return;
  // ok: javascript-browser-open-redirect
  window.location.href = next;
}

function pathPrefix() {
  const id = new URLSearchParams(location.search).get("id");
  // ok: javascript-browser-open-redirect
  window.location.href = "/orders/" + id;
}

function encoded() {
  const q = new URLSearchParams(location.search).get("q");
  // ok: javascript-browser-open-redirect
  location.assign("/search?q=" + encodeURIComponent(q));
}

function allowlisted() {
  const ALLOWED = ["/home", "/settings"];
  const next = new URLSearchParams(location.search).get("next");
  if (!ALLOWED.includes(next)) return;
  // ok: javascript-browser-open-redirect
  location.href = next;
}

function constant() {
  // ok: javascript-browser-open-redirect
  window.location.href = "/login";
}

function reload() {
  // ok: javascript-browser-open-redirect
  window.location.href = window.location.href;
}

function stripHash() {
  // ok: javascript-browser-open-redirect
  location.replace(location.href.split("#")[0]);
}

function go(url) {
  // ok: javascript-browser-open-redirect
  window.location.href = url;
}

async function checkout() {
  const res = await fetch("/api/checkout", { method: "POST", body: JSON.stringify({ cancelUrl: window.location.href }) });
  const json = await res.json();
  // ok: javascript-browser-open-redirect
  window.location.assign(json.url);
}

// ---- Adversarial cases (evasions and their safe twins)
import DOMPurify from "dompurify";

function render(el, data) {
  // (other rule) innerhtml-assignment
  el.innerHTML = "<li>" + data.name + "</li>";
  // (other rule) innerhtml-assignment
  el.insertAdjacentHTML("beforeend", `<li>${data.name}</li>`);
  // (other rule) innerhtml-assignment
  document.write("<p>" + location.hash.slice(1) + "</p>");
  // (other rule) innerhtml-assignment
  el.innerHTML = "";
  // (other rule) innerhtml-assignment
  el.innerHTML = "<b>loading</b>";
  // (other rule) innerhtml-assignment
  el.textContent = data.name;
  // (other rule) innerhtml-assignment
  el.innerHTML = DOMPurify.sanitize(data.html);
  // (other rule) innerhtml-assignment
  el.innerHTML = escapeHtml(data.name);
  // ruleid: javascript-browser-open-redirect
  window.location.href = new URLSearchParams(location.search).get("next");
  // ruleid: javascript-browser-open-redirect
  location.assign(new URL(location.href).searchParams.get("returnUrl"));
  // ok: javascript-browser-open-redirect
  window.location.href = "/login";
  // ok: javascript-browser-open-redirect
  window.location.href = "/items/" + data.id;
  // (other rule) postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "*");
  // (other rule) postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "https://app.example.com");
}

// the page's own address assigned back: reload, parent path, protocol upgrade
function reloadShapes() {
  // ok: javascript-browser-open-redirect
  document.location = document.location.href;
  // ok: javascript-browser-open-redirect
  window.location.href = new URL("../..", window.location.href).href;
  // ok: javascript-browser-open-redirect
  window.location.href = window.location.href.replace("http:", "https:");
}
// a piece cut out of the address is attacker-chosen
function cutOut() {
  const target = window.location.href.split("redirect=")[1];
  // ruleid: javascript-browser-open-redirect
  window.location.href = target;
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, win) {
  // ruleid: javascript-browser-open-redirect
  window.location.href = v;
}

function xfEntryA() {
  xfSink(new URLSearchParams(window.location.search).get("next"), win);
}

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

function xfEntryB() {
  // ruleid: javascript-browser-open-redirect
  window.location.href = xfIdent(new URLSearchParams(window.location.search).get("next"));
}

function xfEntryC() {
  // ok: javascript-browser-open-redirect
  window.location.href = xfConst(new URLSearchParams(window.location.search).get("next"));
}

function xfClean(v, win) {
  const safe = parseInt(v, 10);
  // ok: javascript-browser-open-redirect
  window.location.href = safe;
}

function xfEntryD() {
  xfClean(new URLSearchParams(window.location.search).get("next"), win);
}

class XfRunner {
  run(v, win) {
    // ruleid: javascript-browser-open-redirect
    window.location.href = v;
  }
}
const xfRunner = new XfRunner();

function xfEntryE() {
  xfRunner.run(new URLSearchParams(window.location.search).get("next"), win);
}

function xfInner(v, win) {
  // ruleid: javascript-browser-open-redirect
  window.location.href = v;
}
function xfOuter(v, win) {
  return xfInner(v, win);
}

function xfEntryF() {
  xfOuter(new URLSearchParams(window.location.search).get("next"), win);
}

async function xfLoad(v) {
  return v;
}

function xfEntryP() {
  xfLoad(new URLSearchParams(window.location.search).get("next")).then((pv) => {
    // ruleid: javascript-browser-open-redirect
    window.location.href = pv;
  });
}

function xfEntryQ() {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-browser-open-redirect
    window.location.href = pv;
  });
}
