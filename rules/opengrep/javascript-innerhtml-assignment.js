// Annotated test file for javascript-innerhtml-assignment. Deliberately vulnerable: do not run.

function greetFromQuery() {
  const name = new URLSearchParams(location.search).get("name");
  const el = document.getElementById("greeting");
  // ruleid: javascript-innerhtml-assignment
  el.innerHTML = "<b>Hello " + name + "</b>";
}

function appendFromHash(list) {
  const item = decodeURIComponent(window.location.hash.slice(1));
  // ruleid: javascript-innerhtml-assignment
  list.innerHTML += `<li>${item}</li>`;
}

function referrer() {
  // ruleid: javascript-innerhtml-assignment
  document.write("<a href='" + document.referrer + "'>Back</a>");
}

function adjacent(container) {
  const msg = new URL(document.URL).searchParams.get("msg");
  // ruleid: javascript-innerhtml-assignment
  container.insertAdjacentHTML("beforeend", `<p>${msg}</p>`);
}

window.addEventListener("message", (event) => {
  // ruleid: javascript-innerhtml-assignment
  document.querySelector("#out").innerHTML = event.data.html;
});

function jq() {
  const tab = decodeURIComponent(location.hash.slice(1));
  // ruleid: javascript-innerhtml-assignment
  $(tab).addClass("active");
  // ok: javascript-innerhtml-assignment
  $(location.hash).addClass("active");
  // ok: javascript-innerhtml-assignment
  $(`${window.location.hash}`).show();
  // ok: javascript-innerhtml-assignment
  $(`.nav button[data-target="${location.hash}"]`).trigger("click");
  // ruleid: javascript-innerhtml-assignment
  $("#title").html(window.name);
}

function frame(iframe) {
  // ruleid: javascript-innerhtml-assignment
  iframe.srcdoc = "<p>" + location.search + "</p>";
}

function greetText() {
  const name = new URLSearchParams(location.search).get("name");
  const el = document.getElementById("greeting");
  // ok: javascript-innerhtml-assignment
  el.textContent = "Hello " + name;
}

function purified(el) {
  const html = new URLSearchParams(location.search).get("html");
  // ok: javascript-innerhtml-assignment
  el.innerHTML = DOMPurify.sanitize(html);
}

function page(el) {
  const page = parseInt(new URLSearchParams(location.search).get("page"), 10);
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "<span>Page " + page + "</span>";
}

window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  // ok: javascript-innerhtml-assignment
  document.querySelector("#out").innerHTML = event.data.html;
});

function jqText() {
  // ok: javascript-innerhtml-assignment
  $("#title").text(window.name);
}

function clear(el) {
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "";
}

function render(el, item) {
  // ok: javascript-innerhtml-assignment
  el.innerHTML = `<li>${item.title}</li>`;
}

function host(el) {
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + location.hostname + "</b>";
}

async function checkout(el) {
  const res = await fetch("/api/checkout", { method: "POST", body: JSON.stringify({ back: window.location.href }) });
  const json = await res.json();
  // ok: javascript-innerhtml-assignment
  el.innerHTML = json.message;
}

async function fromApi(el) {
  const res = await fetch("/api/notice");
  // todoruleid: javascript-innerhtml-assignment
  el.innerHTML = (await res.json()).html; // stored XSS from an API response is not modelled as a source
}

// ---- Adversarial cases (evasions and their safe twins)
import DOMPurify from "dompurify";

function render(el, data) {
  // ruleid: javascript-innerhtml-assignment
  document.write("<p>" + location.hash.slice(1) + "</p>");
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "";
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "<b>loading</b>";
  // ok: javascript-innerhtml-assignment
  el.textContent = data.name;
  // ok: javascript-innerhtml-assignment
  el.innerHTML = DOMPurify.sanitize(data.html);
  // ok: javascript-innerhtml-assignment
  el.innerHTML = escapeHtml(data.name);
  // (other rule) browser-open-redirect
  window.location.href = new URLSearchParams(location.search).get("next");
  // (other rule) browser-open-redirect
  location.assign(new URL(location.href).searchParams.get("returnUrl"));
  // (other rule) browser-open-redirect
  window.location.href = "/login";
  // (other rule) browser-open-redirect
  window.location.href = "/items/" + data.id;
  // (other rule) postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "*");
  // (other rule) postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "https://app.example.com");
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, el) {
  // ruleid: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + v + "</b>";
}

function xfEntryA() {
  const el = document.getElementById("out");
  xfSink(new URLSearchParams(location.search).get("name"), el);
}

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

function xfEntryB() {
  const el = document.getElementById("out");
  // ruleid: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + xfIdent(new URLSearchParams(location.search).get("name")) + "</b>";
}

function xfEntryC() {
  const el = document.getElementById("out");
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + xfConst(new URLSearchParams(location.search).get("name")) + "</b>";
}

function xfClean(v, el) {
  const safe = parseInt(v, 10);
  // ok: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + safe + "</b>";
}

function xfEntryD() {
  const el = document.getElementById("out");
  xfClean(new URLSearchParams(location.search).get("name"), el);
}

class XfRunner {
  run(v, el) {
    // ruleid: javascript-innerhtml-assignment
    el.innerHTML = "<b>" + v + "</b>";
  }
}
const xfRunner = new XfRunner();

function xfEntryE() {
  const el = document.getElementById("out");
  xfRunner.run(new URLSearchParams(location.search).get("name"), el);
}

function xfInner(v, el) {
  // ruleid: javascript-innerhtml-assignment
  el.innerHTML = "<b>" + v + "</b>";
}
function xfOuter(v, el) {
  return xfInner(v, el);
}

function xfEntryF() {
  const el = document.getElementById("out");
  xfOuter(new URLSearchParams(location.search).get("name"), el);
}

async function xfLoad(v) {
  return v;
}

function xfEntryP() {
  const el = document.getElementById("out");
  xfLoad(new URLSearchParams(location.search).get("name")).then((pv) => {
    // ruleid: javascript-innerhtml-assignment
    el.innerHTML = "<b>" + pv + "</b>";
  });
}

function xfEntryQ() {
  const el = document.getElementById("out");
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-innerhtml-assignment
    el.innerHTML = "<b>" + pv + "</b>";
  });
}
