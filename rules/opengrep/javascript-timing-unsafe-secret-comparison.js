// Annotated test file for javascript-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
const crypto = require("crypto");
const express = require("express");
const app = express();

app.post("/webhooks/github", express.raw({ type: "*/*" }), (req, res) => {
  const signature = req.get("X-Hub-Signature-256");
  const digest = "sha256=" + crypto.createHmac("sha256", process.env.GITHUB_SECRET).update(req.body).digest("hex");
  // ruleid: javascript-timing-unsafe-secret-comparison
  if (signature !== digest) {
    return res.sendStatus(401);
  }
  res.sendStatus(204);
});

function verifyInline(secret, body, provided) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  return crypto.createHmac("sha256", secret).update(body).digest("hex") === provided;
}

function apiKeyMiddleware(req, res, next) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  if (req.headers["x-api-key"] != config.apiKey) {
    return res.status(401).end();
  }
  next();
}

async function resetPassword(user, token) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  if (user.resetToken === token) {
    return true;
  }
}

function verifyBuffers(expectedSignature, received) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  return Buffer.from(received, "hex").equals(expectedSignature);
}

function csrf(req) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  return req.body._csrf === req.session.csrfToken;
}

// --- safe shapes ---

function safeVerify(secret, body, header) {
  const expected = Buffer.from(crypto.createHmac("sha256", secret).update(body).digest("hex"));
  const actual = Buffer.from(header || "");
  // ok: javascript-timing-unsafe-secret-comparison
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function presence(token, apiKey, signature, tokenType) {
  // ok: javascript-timing-unsafe-secret-comparison
  if (token === undefined || token === null) return false;
  // ok: javascript-timing-unsafe-secret-comparison
  if (apiKey === "") return false;
  // ok: javascript-timing-unsafe-secret-comparison
  if (signature.length !== 64) return false;
  // ok: javascript-timing-unsafe-secret-comparison
  if (tokenType === "Bearer") return true;
  // ok: javascript-timing-unsafe-secret-comparison
  return typeof apiKey === "string";
}

function etag(req, body) {
  const hash = crypto.createHash("sha1").update(body).digest("base64");
  // ok: javascript-timing-unsafe-secret-comparison
  return req.headers["if-none-match"] === hash;
}

function fileChecksum(buf, expectedDigest) {
  const digest = crypto.createHash("sha256").update(buf).digest("hex");
  // ok: javascript-timing-unsafe-secret-comparison
  return digest === expectedDigest;
}

function lexer(tokens, i, prevToken) {
  const token = tokens[i];
  // ok: javascript-timing-unsafe-secret-comparison
  return token === prevToken;
}

function refresh(oldToken, accessToken) {
  // ok: javascript-timing-unsafe-secret-comparison
  if (accessToken !== oldToken) {
    saveToken(accessToken);
  }
}

function secretsManager(secretMap, key, value, rows, change, data) {
  // ok: javascript-timing-unsafe-secret-comparison
  if (value !== secretMap[key].value) return true;
  // ok: javascript-timing-unsafe-secret-comparison
  const row = rows.find((r) => r.secretKey === change.secretKey);
  // ok: javascript-timing-unsafe-secret-comparison
  return data.secret !== UNCHANGED_SECRET && row;
}

function flows(startedIn, apiKey, binding) {
  // ok: javascript-timing-unsafe-secret-comparison
  if (startedIn !== pullRequestSignInSession()) return false;
  // ok: javascript-timing-unsafe-secret-comparison
  return apiKey.startsWith("sk-bound-") !== binding;
}

async function cron(req) {
  const authHeader = req.headers.get("authorization");
  // ruleid: javascript-timing-unsafe-secret-comparison
  if (authHeader !== `Bearer ${process.env.CRON_SECRET}`) {
    return false;
  }
}

test("signature", () => {
  // ok: javascript-timing-unsafe-secret-comparison
  expect(sign(body) === expectedSignature).toBe(true);
});

function routeGuard(authState) {
  // An enum member that names a kind of token, not a secret value.
  // ok: javascript-timing-unsafe-secret-comparison
  if (authState.authUser.authority === Authority.PRE_VERIFICATION_TOKEN) {
    return "mfa";
  }
}

function sameRow(a, b) {
  // Booleans: whether each row has a secret, not the secrets themselves.
  // ok: javascript-timing-unsafe-secret-comparison
  return !!a.secret === !!b.secret;
}

// ---- Adversarial cases (evasions and their safe twins)
import crypto, { createCipheriv, randomBytes, createHash, timingSafeEqual } from "crypto";

// ruleid: javascript-timing-unsafe-secret-comparison
if (req.headers["x-api-key"] === API_KEY) next();
// ruleid: javascript-timing-unsafe-secret-comparison
if (signature !== expectedSignature) return res.sendStatus(401);
// ruleid: javascript-timing-unsafe-secret-comparison
if (hmac.digest("hex") == req.headers["x-hub-signature"]) ok();
// ok: javascript-timing-unsafe-secret-comparison
if (timingSafeEqual(Buffer.from(sig), Buffer.from(expected))) ok();
// ok: javascript-timing-unsafe-secret-comparison
if (user.role === "admin") ok();
// ok: javascript-timing-unsafe-secret-comparison
if (typeof token !== "string") return;
// ok: javascript-timing-unsafe-secret-comparison
if (password === confirmPassword) ok();
// ok: javascript-timing-unsafe-secret-comparison
if (tokenType === "Bearer") ok();
// ok: javascript-timing-unsafe-secret-comparison
if (!apiKey || apiKey.length === 0) return;

// A server module that only takes a type from React is still server code.
import type { ReactNode } from "react";

export function checkWebhookForRender(req, expectedSignature) {
  // ruleid: javascript-timing-unsafe-secret-comparison
  return req.headers["x-signature"] === expectedSignature;
}

function onTokenFieldChange(event, storedToken) {
  // ok: javascript-timing-unsafe-secret-comparison
  return event.target.value === storedToken;
}

function onSecretFieldInput(e, webhookSecret) {
  // ok: javascript-timing-unsafe-secret-comparison
  if (webhookSecret !== e.currentTarget.value) markDirty();
}

function LegacySettings(props) {
  const [apiKey, setApiKey] = React.useState("");
  // ok: javascript-timing-unsafe-secret-comparison
  const changed = props.saved.apiKey !== apiKey;
  return changed;
}

// Browser-side setup form: everything below runs in the page.
import { useEffect, useState } from "react";

export function PaymentSetup(props) {
  const [keyData, setKeyData] = useState(props.saved);
  const [apiKey, setApiKey] = useState("");

  useEffect(() => {
    // ok: javascript-timing-unsafe-secret-comparison
    if (apiKey && keyData?.apiKey !== apiKey) {
      setKeyData({ ...keyData, dirty: true });
    }
  }, [apiKey, keyData]);

  const onSubmit = (values) => {
    // ok: javascript-timing-unsafe-secret-comparison
    return values.webhookSecret === keyData.webhookSecret;
  };
  return onSubmit;
}

const SecretField = ({ stored }) => {
  const [secret, setSecret] = useState("");
  // ok: javascript-timing-unsafe-secret-comparison
  return secret !== stored.secret;
};
