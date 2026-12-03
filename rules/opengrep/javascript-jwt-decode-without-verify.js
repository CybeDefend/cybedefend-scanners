// Annotated test file for javascript-jwt-decode-without-verify. Deliberately vulnerable: do not run.
const jwt = require("jsonwebtoken");
const express = require("express");
const app = express();

app.get("/me", (req, res) => {
  const token = req.headers.authorization.split(" ")[1];
  // ruleid: javascript-jwt-decode-without-verify
  const claims = jwt.decode(token);
  res.json(loadUser(claims.sub));
});

app.get("/admin", (req, res, next) => {
  // ruleid: javascript-jwt-decode-without-verify
  if (jwt.decode(req.cookies.session, { complete: true }).payload.role !== "admin") return res.sendStatus(403);
  next();
});

app.get("/kid", (req, res) => {
  const token = req.get("Authorization").slice(7);
  // ok: javascript-jwt-decode-without-verify
  const { header } = jwt.decode(token, { complete: true });
  res.json(jwt.verify(token, keys[header.kid], { algorithms: ["RS256"] }));
});

const middleware = async (req, res, next) => {
  // ok: javascript-jwt-decode-without-verify
  const kid = jwt.decode(req.cookies.token, { complete: true }).header.kid;
  try {
    req.user = jwt.verify(req.cookies.token, await getKey(kid));
    next();
  } catch (e) {
    res.sendStatus(401);
  }
};

async function fromIdp(code) {
  const tokens = await exchangeCode(code);
  // ok: javascript-jwt-decode-without-verify
  return jwt.decode(tokens.id_token);
}

const decoder = {
  // ok: javascript-jwt-decode-without-verify
  decode: (text) => Buffer.from(text, "base64").toString(),
};

// ---- More shapes
import jwt from "jsonwebtoken";

app2.get("/me", (req, res) => {
  // ruleid: javascript-jwt-decode-without-verify
  const payload = jwt.decode(req.headers.authorization.split(" ")[1]);
  if (payload.role === "admin") return res.json(secrets);
});
app2.get("/me2", (req, res) => {
  // ok: javascript-jwt-decode-without-verify
  const payload = jwt.verify(req.headers.authorization.split(" ")[1], PUBLIC_KEY, { algorithms: ["RS256"] });
  res.json(payload);
});
