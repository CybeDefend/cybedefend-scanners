// Annotated test file for javascript-electron-permission-handler-allow-all. Deliberately vulnerable: do not run.
const { app, session } = require("electron");

const ALLOWED = new Set(["notifications", "clipboard-sanitized-write"]);
const APP_ORIGIN = "app://bundle";

app.whenReady().then(() => {
  // ruleid: javascript-electron-permission-handler-allow-all
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => callback(true));

  const ses = session.fromPartition("persist:main");
  // ruleid: javascript-electron-permission-handler-allow-all
  ses.setPermissionRequestHandler((wc, permission, callback, details) => {
    callback(true);
  });

  // ruleid: javascript-electron-permission-handler-allow-all
  ses.setPermissionRequestHandler(function (wc, permission, cb) {
    cb(true);
  });

  // ruleid: javascript-electron-permission-handler-allow-all
  ses.setPermissionCheckHandler(() => true);

  // ruleid: javascript-electron-permission-handler-allow-all
  ses.setPermissionCheckHandler(function (wc, permission, origin) {
    return true;
  });

  // ruleid: javascript-electron-permission-handler-allow-all
  ses.setDevicePermissionHandler((details) => true);

  // ok: javascript-electron-permission-handler-allow-all
  ses.setPermissionRequestHandler((wc, permission, callback) => {
    const origin = new URL(wc.getURL()).origin;
    callback(origin === APP_ORIGIN && ALLOWED.has(permission));
  });

  // ok: javascript-electron-permission-handler-allow-all
  ses.setPermissionRequestHandler((wc, permission, callback) => callback(false));

  // ok: javascript-electron-permission-handler-allow-all
  ses.setPermissionCheckHandler((wc, permission) => ALLOWED.has(permission));

  // ok: javascript-electron-permission-handler-allow-all
  ses.setPermissionRequestHandler((wc, permission, callback) => {
    if (permission === "notifications") {
      callback(true);
      return;
    }
    callback(false);
  });

  // ok: javascript-electron-permission-handler-allow-all
  ses.setPermissionCheckHandler(() => false);
});

// ---- More shapes
import { app, BrowserWindow, shell, session, ipcMain } from "electron";

// ruleid: javascript-electron-permission-handler-allow-all
session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => callback(true));
// ok: javascript-electron-permission-handler-allow-all
session.defaultSession.setPermissionRequestHandler((wc, permission, callback) => callback(permission === "notifications"));
