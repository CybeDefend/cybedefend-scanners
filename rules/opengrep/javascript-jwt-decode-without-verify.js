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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-jwt-decode-without-verify
  const claims = jwt.decode(v);
}

app.get("/xfA", (req, res) => {
  xfSink(req.headers.authorization, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", (req, res) => {
  // ruleid: javascript-jwt-decode-without-verify
  const claims = jwt.decode(xfIdent(req.headers.authorization));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-jwt-decode-without-verify
  const claims = jwt.decode(xfConst(req.headers.authorization));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-jwt-decode-without-verify
  const claims = jwt.decode(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.headers.authorization, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-jwt-decode-without-verify
    const claims = jwt.decode(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.headers.authorization, res);
});

function xfInner(v, res) {
  // ruleid: javascript-jwt-decode-without-verify
  const claims = jwt.decode(v);
}
function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", (req, res) => {
  xfOuter(req.headers.authorization, res);
});

function xfRead(req) {
  return req.headers.authorization;
}

app.get("/xfG", (req, res) => {
  // ruleid: javascript-jwt-decode-without-verify
  const claims = jwt.decode(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.headers.authorization).then((pv) => {
    // ruleid: javascript-jwt-decode-without-verify
    const claims = jwt.decode(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-jwt-decode-without-verify
    const claims = jwt.decode(pv);
  });
});
