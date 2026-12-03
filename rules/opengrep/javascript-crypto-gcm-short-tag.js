// Annotated test file for javascript-crypto-gcm-short-tag. Deliberately vulnerable: do not run.
const crypto = require("crypto");

function tags(key, iv, n) {
  // ruleid: javascript-crypto-gcm-short-tag
  const a = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 8 });
  // ruleid: javascript-crypto-gcm-short-tag
  const b = crypto.createDecipheriv("aes-128-gcm", key, iv, { authTagLength: 12 });
  // ruleid: javascript-crypto-gcm-short-tag
  const c = crypto.createCipheriv("aes-256-ccm", key, iv, { authTagLength: 4 });
  // ok: javascript-crypto-gcm-short-tag
  const d = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  // ok: javascript-crypto-gcm-short-tag
  const e = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: n });
  // ok: javascript-crypto-gcm-short-tag
  const f = crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 });
  return [a, b, c, d, e, f];
}

async function web(key, iv, data) {
  // ruleid: javascript-crypto-gcm-short-tag
  await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 96 }, key, data);
  // ok: javascript-crypto-gcm-short-tag
  await crypto.subtle.encrypt({ name: "AES-GCM", iv, tagLength: 128 }, key, data);
  // ok: javascript-crypto-gcm-short-tag
  return crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data);
}

// ---- More shapes
import crypto from "crypto";

// ruleid: javascript-crypto-gcm-short-tag
const g3 = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 4 });
// ok: javascript-crypto-gcm-short-tag
const g4 = crypto.createDecipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
