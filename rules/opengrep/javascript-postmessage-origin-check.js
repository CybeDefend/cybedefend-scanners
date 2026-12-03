// Annotated test file for javascript-postmessage-origin-check. Deliberately vulnerable: do not run.

// ruleid: javascript-postmessage-origin-check
window.addEventListener("message", (event) => {
  applyTheme(event.data.theme);
});

// ruleid: javascript-postmessage-origin-check
window.addEventListener("message", function (e) {
  if (e.data.type === "login") {
    sessionStorage.setItem("token", e.data.token);
  }
});

// ruleid: javascript-postmessage-origin-check
window.onmessage = function (msg) {
  document.title = msg.data;
};

// ok: javascript-postmessage-origin-check
window.addEventListener("message", (event) => {
  if (event.origin !== "https://app.example.com") return;
  applyTheme(event.data.theme);
});

// ok: javascript-postmessage-origin-check
window.addEventListener("message", function (e) {
  if (e.source !== frame.contentWindow) return;
  resize(e.data.height);
});

// ok: javascript-postmessage-origin-check
window.addEventListener("message", async (event) => {
  if (!ALLOWED_ORIGINS.includes(event.origin)) return;
  await handle(event.data);
});

// ok: javascript-postmessage-origin-check
window.addEventListener("message", () => {
  refresh();
});

// ok: javascript-postmessage-origin-check
window.addEventListener("resize", (event) => {
  layout(event.data);
});

// ok: javascript-postmessage-origin-check
self.addEventListener("message", (event) => {
  postMessage(work(event.data));
});

// ---- Adversarial cases (evasions and their safe twins)

// ruleid: javascript-postmessage-origin-check
window.addEventListener("message", (e) => {
  document.getElementById("out").innerHTML = e.data.html;
});
// ok: javascript-postmessage-origin-check
window.addEventListener("message", (e) => {
  if (e.origin !== "https://app.example.com") return;
  handle(e.data);
});
