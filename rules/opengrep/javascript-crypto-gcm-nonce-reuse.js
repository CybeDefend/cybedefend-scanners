// Annotated test file for javascript-crypto-gcm-nonce-reuse. Deliberately vulnerable: do not run.
const crypto = require("crypto");

const KEY = crypto.scryptSync(process.env.APP_SECRET, "salt-from-config", 32);
const IV = crypto.randomBytes(12);
const WEB_IV = crypto.getRandomValues(new Uint8Array(12));
let sharedNonce = crypto.randomBytes(12);

function encryptToken(text) {
  // ruleid: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, IV);
  return Buffer.concat([cipher.update(text), cipher.final(), cipher.getAuthTag()]);
}

const encryptArrow = (text) => {
  // ruleid: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("chacha20-poly1305", KEY, sharedNonce, { authTagLength: 16 });
  return cipher.update(text);
};

class Vault {
  seal(data) {
    // ruleid: javascript-crypto-gcm-nonce-reuse
    const cipher = crypto.createCipheriv("aes-128-gcm", KEY.subarray(0, 16), IV);
    return cipher.update(data);
  }
}

async function webSeal(key, data) {
  // ruleid: javascript-crypto-gcm-nonce-reuse
  return crypto.subtle.encrypt({ name: "AES-GCM", iv: WEB_IV }, key, data);
}

// --- safe shapes ---

function encryptFresh(text) {
  const iv = crypto.randomBytes(12);
  // ok: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  return Buffer.concat([iv, cipher.update(text), cipher.final(), cipher.getAuthTag()]);
}

function encryptShadow(text) {
  const IV = crypto.randomBytes(12);
  // ok: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, IV);
  return cipher.update(text);
}

function encryptReassigned(text) {
  sharedNonce = crypto.randomBytes(12);
  // ok: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, sharedNonce);
  return cipher.update(text);
}

function decryptToken(payload) {
  // ok: javascript-crypto-gcm-nonce-reuse
  const decipher = crypto.createDecipheriv("aes-256-gcm", KEY, IV);
  return decipher;
}

function encryptCbc(text) {
  // CBC with a reused IV is a different weakness; this rule is about AEAD nonces.
  // ok: javascript-crypto-gcm-nonce-reuse
  const cipher = crypto.createCipheriv("aes-256-cbc", KEY, crypto.randomBytes(16));
  return cipher.update(text);
}

const top = crypto.createCipheriv("aes-256-gcm", KEY, crypto.randomBytes(12));

// ---- More shapes
import crypto from "crypto";

// ---- GCM
// ok: javascript-crypto-gcm-nonce-reuse
const g2 = crypto.createCipheriv("aes-256-gcm", key, crypto.randomBytes(12));
