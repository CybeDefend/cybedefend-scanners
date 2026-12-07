// Annotated test file for javascript-cookie-insecure-flags. Deliberately vulnerable: do not run.
const session = require("express-session");
const cookieSession = require("cookie-session");
const express = require("express");
const app = express();

app.post("/login", (req, res) => {
  // ruleid: javascript-cookie-insecure-flags
  res.cookie("session_id", createSession(req.body), { httpOnly: false, secure: true });
  // ruleid: javascript-cookie-insecure-flags
  res.cookie("refreshToken", issueRefresh(), { httpOnly: true, secure: false });
  res.end();
});

app.use(
  // ruleid: javascript-cookie-insecure-flags
  session({ secret: process.env.SECRET, cookie: { httpOnly: false, maxAge: 3600000 } }),
);

// ruleid: javascript-cookie-insecure-flags
app.use(cookieSession({ name: "sess", keys: [process.env.KEY], httpOnly: false }));

app.post("/login-safe", (req, res) => {
  // ok: javascript-cookie-insecure-flags
  res.cookie("session_id", createSession(req.body), { httpOnly: true, secure: true, sameSite: "lax" });
  res.end();
});

app.get("/theme", (req, res) => {
  // ok: javascript-cookie-insecure-flags
  res.cookie("theme", req.query.theme, { httpOnly: false });
  res.end();
});

app.use(
  // ok: javascript-cookie-insecure-flags
  session({ secret: process.env.SECRET, cookie: { secure: process.env.NODE_ENV === "production", httpOnly: true } }),
);

app.get("/csrf", (req, res) => {
  // ok: javascript-cookie-insecure-flags
  res.cookie("XSRF-TOKEN", req.csrfToken(), { secure: true });
  res.end();
});

// ---- Adversarial cases (evasions and their safe twins)

// ruleid: javascript-cookie-insecure-flags
res.cookie("session", sid, { httpOnly: false, secure: true });
// ruleid: javascript-cookie-insecure-flags
app.use(session({ secret: SECRET, cookie: { secure: false } }));
// ok: javascript-cookie-insecure-flags
res.cookie("theme", "dark", { httpOnly: false });
// ok: javascript-cookie-insecure-flags
res.cookie("session", sid, { httpOnly: true, secure: true, sameSite: "lax" });
