// Annotated test file for javascript-crypto-static-iv. Deliberately vulnerable: do not run.
const crypto = require("crypto");

const KEY = crypto.scryptSync(process.env.APP_SECRET, "salt-from-config", 32);

function encryptLiteral(text) {
  // ruleid: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-256-cbc", KEY, "0123456789abcdef");
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function encryptZero(text) {
  // ruleid: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, Buffer.alloc(12, 0));
  return Buffer.concat([cipher.update(text), cipher.final()]);
}

function encryptHex(text) {
  // ruleid: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-256-ctr", KEY, Buffer.from("00112233445566778899aabbccddeeff", "hex"));
  return cipher.update(text);
}

function encryptVar(text) {
  const iv = Buffer.from("fixed-iv-1234567");
  // ruleid: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-128-cbc", KEY.subarray(0, 16), iv);
  return cipher.update(text);
}

async function webEncrypt(key, data) {
  // ruleid: javascript-crypto-static-iv
  return crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, key, data);
}

function encryptRandom(text) {
  const iv = crypto.randomBytes(12);
  // ok: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-256-gcm", KEY, iv);
  return Buffer.concat([iv, cipher.update(text), cipher.final(), cipher.getAuthTag()]);
}

function decrypt(payload) {
  const iv = payload.subarray(0, 12);
  // ok: javascript-crypto-static-iv
  const decipher = crypto.createDecipheriv("aes-256-gcm", KEY, iv);
  return decipher;
}

function encryptWithIv(text, iv) {
  // ok: javascript-crypto-static-iv
  const cipher = crypto.createCipheriv("aes-256-cbc", KEY, Buffer.from(iv, "hex"));
  return cipher.update(text);
}

async function webEncryptRandom(key, data) {
  // ok: javascript-crypto-static-iv
  return crypto.subtle.encrypt({ name: "AES-GCM", iv: crypto.getRandomValues(new Uint8Array(12)) }, key, data);
}

// ---- Adversarial cases (evasions and their safe twins)
import crypto, { createCipheriv, randomBytes, createHash, timingSafeEqual } from "crypto";

// ruleid: javascript-crypto-static-iv
const s1 = crypto.createCipheriv("aes-256-cbc", key, Buffer.alloc(16, 0));
const fixedIv = Buffer.from("0123456789abcdef");
// ruleid: javascript-crypto-static-iv
const s2 = crypto.createCipheriv("aes-256-cbc", key, fixedIv);
// ruleid: javascript-crypto-static-iv
const s3 = createCipheriv("aes-256-cbc", key, "0000000000000000");
// ok: javascript-crypto-static-iv
const s4 = crypto.createCipheriv("aes-256-cbc", key, crypto.randomBytes(16));
