// Annotated test file for javascript-cleartext-websocket. Deliberately vulnerable: do not run.
const WS = require("ws");

// ruleid: javascript-cleartext-websocket
const feed = new WebSocket("ws://stream.example.com/prices");

// ruleid: javascript-cleartext-websocket
const client = new WS.WebSocket("ws://10.0.4.12:8080/events", { headers: { authorization: "Bearer x" } });

// ruleid: javascript-cleartext-websocket
const rws = new ReconnectingWebSocket("ws://chat.example.org");

// ok: javascript-cleartext-websocket
const secure = new WebSocket("wss://stream.example.com/prices");

// ok: javascript-cleartext-websocket
const local = new WebSocket("ws://localhost:3000/hmr");

// ok: javascript-cleartext-websocket
const loop = new WebSocket("ws://127.0.0.1:9222/devtools/browser");

// ok: javascript-cleartext-websocket
const proto = location.protocol === "https:" ? "wss:" : "ws:";
const auto = new WebSocket(`${proto}//${location.host}/socket`);

// ok: javascript-cleartext-websocket
const configured = new WebSocket(process.env.WS_URL);

// ---- More shapes

// ruleid: javascript-cleartext-websocket
const ws = new WebSocket("ws://api.example.com/stream");
// ok: javascript-cleartext-websocket
const ws2 = new WebSocket("wss://api.example.com/stream");
// ok: javascript-cleartext-websocket
const ws3 = new WebSocket("ws://localhost:8080");
