// Annotated test file for javascript-electron-open-external-untrusted. Deliberately vulnerable: do not run.
import { app, BrowserWindow, ipcMain, shell } from "electron";
import * as electron from "electron";

const ALLOWED_PROTOCOLS = new Set(["https:", "mailto:"]);
const URL_REG = /^https?:\/\//i;

ipcMain.handle("open-link", async (_event, url: string) => {
  // ruleid: javascript-electron-open-external-untrusted
  await shell.openExternal(url);
});

ipcMain.on("open-link-legacy", (event, url) => {
  // ruleid: javascript-electron-open-external-untrusted
  shell.openExternal(url).catch(() => {});
});

ipcMain.handle("open-file", async function (_e, fullPath: string) {
  // ruleid: javascript-electron-open-external-untrusted
  return await shell.openPath(fullPath);
});

ipcMain.handle("open-docs", async (_e, page: string) => {
  // ok: javascript-electron-open-external-untrusted
  await electron.shell.openExternal("https://docs.example.com/" + page.replace(/^\//, ""), { activate: true });
});

ipcMain.handle("open-https", async (_e, url: string) => {
  if (!url.startsWith("https://")) return;
  // ok: javascript-electron-open-external-untrusted
  await shell.openExternal(url);
});

ipcMain.handle("open-checked", async (_e, url: string) => {
  const parsed = new URL(url);
  if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
    return false;
  }
  // ok: javascript-electron-open-external-untrusted
  await shell.openExternal(url);
  return true;
});

ipcMain.handle("open-regex", async (_e, url: string) => {
  if (URL_REG.test(url)) {
    // ok: javascript-electron-open-external-untrusted
    shell.openExternal(url);
  }
});

ipcMain.handle("open-validated", async (_e, url: string) => {
  if (!isSafeExternalUrl(url)) throw new Error("blocked");
  // ok: javascript-electron-open-external-untrusted
  await shell.openExternal(url);
});

ipcMain.handle("open-help", async () => {
  // ok: javascript-electron-open-external-untrusted
  await shell.openExternal("https://example.com/help");
});

function createWindow() {
  const win = new BrowserWindow({ width: 800, height: 600 });

  win.webContents.setWindowOpenHandler(({ url }) => {
    // ruleid: javascript-electron-open-external-untrusted
    shell.openExternal(url);
    return { action: "deny" };
  });

  win.webContents.setWindowOpenHandler((details) => {
    // ruleid: javascript-electron-open-external-untrusted
    shell.openExternal(details.url);
    return { action: "deny" };
  });

  win.webContents.setWindowOpenHandler((details) => {
    if (new URL(details.url).protocol === "https:") {
      // ok: javascript-electron-open-external-untrusted
      shell.openExternal(details.url);
    }
    return { action: "deny" };
  });

  win.webContents.on("will-navigate", (event, url) => {
    event.preventDefault();
    // ruleid: javascript-electron-open-external-untrusted
    shell.openExternal(url);
  });

  win.webContents.on("did-finish-load", (event, url) => {
    // ok: javascript-electron-open-external-untrusted
    shell.openExternal(url);
  });
}

ipcMain.handle("open-scheme", async (_e, host: string) => {
  // ruleid: javascript-electron-open-external-untrusted
  await shell.openExternal(`${host}/index.html`);
});

app.on("open-url", (event, deepLink) => {
  const target = new URL(deepLink).searchParams.get("redirect");
  // ruleid: javascript-electron-open-external-untrusted
  shell.openExternal(target);
});

// A renderer helper with the same name is not the main-process shell module.
function openFromRenderer(url: string) {
  // ok: javascript-electron-open-external-untrusted
  window.electron.shell.openExternal(url);
}

// ---- More shapes
import { app, BrowserWindow, shell, session, ipcMain } from "electron";

ipcMain.handle("open-link", (event, url) => {
  // ruleid: javascript-electron-open-external-untrusted
  shell.openExternal(url);
});
ipcMain.handle("open-link-checked", (event, url) => {
  const parsed = new URL(url);
  if (parsed.protocol !== "https:") return;
  // ok: javascript-electron-open-external-untrusted
  shell.openExternal(url);
});
// ok: javascript-electron-open-external-untrusted
shell.openExternal("https://example.com/docs");
