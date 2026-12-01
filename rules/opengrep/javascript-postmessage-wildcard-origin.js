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
