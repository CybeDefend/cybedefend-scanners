// Annotated test file for javascript-electron-insecure-webpreferences. Deliberately vulnerable: do not run.
const { app, BrowserWindow, BrowserView, WebContentsView } = require("electron");
const path = require("path");

const isDev = process.env.NODE_ENV === "development";

function legacyWindow() {
  // ruleid: javascript-electron-insecure-webpreferences
  return new BrowserWindow({
    width: 1024,
    height: 768,
    webPreferences: {
      nodeIntegration: true,
      contextIsolation: true,
    },
  });
}

function noIsolation() {
  // ruleid: javascript-electron-insecure-webpreferences
  return new BrowserWindow({
    webPreferences: { preload: path.join(__dirname, "preload.js"), contextIsolation: false },
  });
}

function crossOrigin() {
  // ruleid: javascript-electron-insecure-webpreferences
  const view = new BrowserView({ webPreferences: { webSecurity: false } });
  return view;
}

function unsandboxed() {
  // ruleid: javascript-electron-insecure-webpreferences
  return new WebContentsView({ webPreferences: { sandbox: false, preload: path.join(__dirname, "p.js") } });
}

// ruleid: javascript-electron-insecure-webpreferences
const workerOptions = { show: false, webPreferences: { nodeIntegrationInWorker: true } };

// ruleid: javascript-electron-insecure-webpreferences
const mixed = { webPreferences: { allowRunningInsecureContent: true } };

// ruleid: javascript-electron-insecure-webpreferences
const blink = { webPreferences: { enableBlinkFeatures: "CSSVariables" } };

// ruleid: javascript-electron-insecure-webpreferences
const experimental = { webPreferences: { experimentalFeatures: true } };

app.on("web-contents-created", (event, contents) => {
  contents.on("will-attach-webview", (e, webPreferences) => {
    // ruleid: javascript-electron-insecure-webpreferences
    webPreferences.nodeIntegration = true;
  });
});

app.on("web-contents-created", (event, contents) => {
  contents.on("will-attach-webview", (e, webPreferences) => {
    delete webPreferences.preload;
    // ok: javascript-electron-insecure-webpreferences
    webPreferences.nodeIntegration = false;
  });
});

function secureWindow() {
  // ok: javascript-electron-insecure-webpreferences
  return new BrowserWindow({
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
    },
  });
}

function devOnlyWebSecurity() {
  // ok: javascript-electron-insecure-webpreferences
  return new BrowserWindow({ webPreferences: { webSecurity: !isDev, contextIsolation: true } });
}

// A settings object of another library with the same option names is not a webPreferences block.
// ok: javascript-electron-insecure-webpreferences
const proxyConfig = { sandbox: false, webSecurity: false };

// ok: javascript-electron-insecure-webpreferences
const editorPrefs = { preferences: { nodeIntegration: true } };

// ---- More shapes
import { app, BrowserWindow, shell, session, ipcMain } from "electron";

// ruleid: javascript-electron-insecure-webpreferences
const w1 = new BrowserWindow({ webPreferences: { nodeIntegration: true, contextIsolation: false } });
// ruleid: javascript-electron-insecure-webpreferences
const w2 = new BrowserWindow({ width: 800, webPreferences: { webSecurity: false } });
// ruleid: javascript-electron-insecure-webpreferences
const w3 = new BrowserWindow({ webPreferences: { sandbox: false, preload } });
// ok: javascript-electron-insecure-webpreferences
const w4 = new BrowserWindow({ webPreferences: { contextIsolation: true, nodeIntegration: false, sandbox: true, preload } });
