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
