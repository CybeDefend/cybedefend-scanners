// Annotated test file for javascript-postmessage-wildcard-origin. Deliberately vulnerable: do not run.

function sendToken(token) {
  // ruleid: javascript-postmessage-wildcard-origin
  window.parent.postMessage({ type: "auth", token }, "*");
}

function notifyOpener(user) {
  // ruleid: javascript-postmessage-wildcard-origin
  window.opener.postMessage(user, "*");
}

function toFrame(iframe, data) {
  // ruleid: javascript-postmessage-wildcard-origin
  iframe.contentWindow.postMessage(data, { targetOrigin: "*" });
}

function sendTokenSafe(token) {
  // ok: javascript-postmessage-wildcard-origin
  window.parent.postMessage({ type: "auth", token }, "https://app.example.com");
}

function toWorker(worker, job) {
  // ok: javascript-postmessage-wildcard-origin
  worker.postMessage(job);
}

function inWorker(result) {
  // ok: javascript-postmessage-wildcard-origin
  self.postMessage(result);
}

function channel(port, msg) {
  // ok: javascript-postmessage-wildcard-origin
  port.postMessage(msg);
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
  // (other rule) browser-open-redirect
  window.location.href = new URLSearchParams(location.search).get("next");
  // (other rule) browser-open-redirect
  location.assign(new URL(location.href).searchParams.get("returnUrl"));
  // (other rule) browser-open-redirect
  window.location.href = "/login";
  // (other rule) browser-open-redirect
  window.location.href = "/items/" + data.id;
  // ruleid: javascript-postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "*");
  // ok: javascript-postmessage-wildcard-origin
  parent.postMessage({ token: data.token }, "https://app.example.com");
}
