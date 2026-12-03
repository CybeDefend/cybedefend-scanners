// Annotated test file for javascript-hardcoded-secret. Deliberately vulnerable: do not run.
const jwt = require("jsonwebtoken");
const crypto = require("crypto");
const session = require("express-session");
const cookieSession = require("cookie-session");
const cookieParser = require("cookie-parser");
const { Strategy: JwtStrategy, ExtractJwt } = require("passport-jwt");
const { SignJWT } = require("jose");
const express = require("express");
const app = express();

function issue(user) {
  // ruleid: javascript-hardcoded-secret
  return jwt.sign({ sub: user.id }, "s3cr3t-signing-key", { expiresIn: "1h" });
}

function check(token) {
  // ruleid: javascript-hardcoded-secret
  return jwt.verify(token, process.env.JWT_SECRET || "dev-secret-change-me");
}

// ruleid: javascript-hardcoded-secret
app.use(session({ secret: "keyboard cat", resave: false, saveUninitialized: false }));

// ruleid: javascript-hardcoded-secret
app.use(cookieSession({ name: "session", keys: ["first-key-123", process.env.KEY2] }));

// ruleid: javascript-hardcoded-secret
app.use(cookieParser("cookie-signing-secret"));

passport.use(
  // ruleid: javascript-hardcoded-secret
  new JwtStrategy({ jwtFromRequest: ExtractJwt.fromAuthHeaderAsBearerToken(), secretOrKey: "jwt-secret-key" }, verify),
);

function sign(body) {
  // ruleid: javascript-hardcoded-secret
  return crypto.createHmac("sha256", "webhook-signing-secret").update(body).digest("hex");
}

async function joseSign(claims) {
  // ruleid: javascript-hardcoded-secret
  return new SignJWT(claims).setProtectedHeader({ alg: "HS256" }).sign(new TextEncoder().encode("jose-secret-value"));
}

function issueEnv(user) {
  // ok: javascript-hardcoded-secret
  return jwt.sign({ sub: user.id }, process.env.JWT_SECRET, { expiresIn: "1h" });
}

function issueConfig(user, config) {
  // ok: javascript-hardcoded-secret
  return jwt.sign({ sub: user.id }, config.jwt.secret);
}

// ok: javascript-hardcoded-secret
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

function digest(body, key) {
  // ok: javascript-hardcoded-secret
  return crypto.createHmac("sha256", key).update(body).digest("hex");
}

function hash(body) {
  // ok: javascript-hardcoded-secret
  return crypto.createHash("sha256").update("salt").digest("hex");
}

function encodeText(text) {
  // ok: javascript-hardcoded-secret
  return new TextEncoder().encode("hello world");
}

// ok: javascript-hardcoded-secret
app.use(session({ store, secret: settingsCache.get("admin_session_secret"), resave: false }));

function apiKey(knex) {
  // ok: javascript-hardcoded-secret
  return knex("api_keys").insert({ type: "admin", secret: createSecret("admin") });
}

// ---- Adversarial cases (evasions and their safe twins)
import jwt from "jsonwebtoken";

// ruleid: javascript-hardcoded-secret
const jwtToken = jwt.sign({ id }, "s3cr3t-signing-key-123");
// ruleid: javascript-hardcoded-secret
app.use(session({ secret: "keyboard cat", resave: false }));
// ok: javascript-hardcoded-secret
const jwtToken2 = jwt.sign({ id }, config.jwtSecret);
// ok: javascript-hardcoded-secret
const passwordField = "password";
// ok: javascript-hardcoded-secret
const SECRET_HEADER = "x-webhook-secret";
