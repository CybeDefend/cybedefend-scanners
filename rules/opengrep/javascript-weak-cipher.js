// Annotated test file for javascript-weak-cipher. Deliberately vulnerable: do not run.
const crypto = require("crypto");

function encryptLegacy(text, password) {
  // ruleid: javascript-weak-cipher
  const cipher = crypto.createCipher("aes-256-cbc", password);
  return cipher.update(text, "utf8", "hex") + cipher.final("hex");
}

function decryptLegacy(data, password) {
  // ruleid: javascript-weak-cipher
  const decipher = crypto.createDecipher("aes192", password);
  return decipher.update(data, "hex", "utf8") + decipher.final("utf8");
}

function ecb(key, data) {
  // ruleid: javascript-weak-cipher
  return crypto.createCipheriv("aes-128-ecb", key, null).update(data);
}

function des(key, iv, data) {
  // ruleid: javascript-weak-cipher
  return crypto.createCipheriv("des-ede3-cbc", key, iv).update(data);
}

function rc4(key, data) {
  // ruleid: javascript-weak-cipher
  return crypto.createDecipheriv("rc4", key, "").update(data);
}

function gcm(key, data) {
  const iv = crypto.randomBytes(12);
  // ok: javascript-weak-cipher
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return Buffer.concat([iv, cipher.update(data), cipher.final(), cipher.getAuthTag()]);
}

function cbc(key, data) {
  // ok: javascript-weak-cipher
  return crypto.createCipheriv("aes-256-cbc", key, crypto.randomBytes(16)).update(data);
}

function chacha(key, iv, data) {
  // ok: javascript-weak-cipher
  return crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 }).update(data);
}

// ---- Adversarial cases (evasions and their safe twins)
import crypto, { createCipheriv, randomBytes, createHash, timingSafeEqual } from "crypto";
import CryptoJS from "crypto-js";
import forge from "node-forge";

// ruleid: javascript-weak-cipher
const c1 = CryptoJS.DES.encrypt(data, key);
// ruleid: javascript-weak-cipher
const c2 = CryptoJS.RC4.encrypt(data, key);
// ruleid: javascript-weak-cipher
const c3 = CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.ECB });
// ruleid: javascript-weak-cipher
const c4 = forge.cipher.createCipher("DES-ECB", key);
// ruleid: javascript-weak-cipher
const c5 = createCipheriv("aes-256-ecb", key, null);
// ruleid: javascript-weak-cipher
const c6 = crypto.createCipheriv("des-ede3-cbc", key, iv);
// ok: javascript-weak-cipher
const c7 = crypto.createCipheriv("aes-256-gcm", key, iv);
// ok: javascript-weak-cipher
const c8 = CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.CBC, iv });
// ok: javascript-weak-cipher
const c9 = crypto.createCipheriv("chacha20-poly1305", key, iv, { authTagLength: 16 });
