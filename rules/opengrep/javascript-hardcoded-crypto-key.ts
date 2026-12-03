// Annotated test file for javascript-hardcoded-crypto-key. Deliberately vulnerable: do not run.
import crypto, { createCipheriv, randomBytes } from "crypto";
import CryptoJS from "crypto-js";

const SECRET_KEY = "0123456789abcdef0123456789abcdef";

export function literal(text: string) {
  const iv = randomBytes(12);
  // ruleid: javascript-hardcoded-crypto-key
  const c = crypto.createCipheriv("aes-256-gcm", "0123456789abcdef0123456789abcdef", iv);
  return Buffer.concat([c.update(text), c.final()]);
}

export function buffer(text: string) {
  const iv = randomBytes(16);
  // ruleid: javascript-hardcoded-crypto-key
  const c = createCipheriv("aes-256-cbc", Buffer.from("c2VjcmV0LWtleS0wMTIzNDU2Nzg5MDEyMzQ1Njc4OQ==", "base64"), iv);
  return c.update(text, "utf8", "hex") + c.final("hex");
}

export function constant(data: Buffer, iv: Buffer) {
  // A key held in a module constant is not followed: matching every constant is too slow on large code bases.
  // todoruleid: javascript-hardcoded-crypto-key
  const d = crypto.createDecipheriv("aes-256-cbc", SECRET_KEY, iv);
  return Buffer.concat([d.update(data), d.final()]);
}

export function cryptoJs(value: string) {
  // ruleid: javascript-hardcoded-crypto-key
  return CryptoJS.AES.encrypt(value, "my-frontend-passphrase").toString();
}

export function cryptoJsDecrypt(value: string) {
  // A key held in a module constant is not followed: matching every constant is too slow on large code bases.
  // todoruleid: javascript-hardcoded-crypto-key
  return CryptoJS.AES.decrypt(value, SECRET_KEY).toString(CryptoJS.enc.Utf8);
}

export function fromEnv(text: string) {
  const iv = randomBytes(12);
  // ok: javascript-hardcoded-crypto-key
  const c = crypto.createCipheriv("aes-256-gcm", Buffer.from(process.env.APP_KEY!, "hex"), iv);
  return c.update(text);
}

export function envBase64(text: string) {
  // ok: javascript-hardcoded-crypto-key
  const c = crypto.createCipheriv("aes-256-gcm", Buffer.from(process.env.APP_KEY!, "base64"), randomBytes(12));
  return c.update(text);
}

export function generated(text: string) {
  const key = randomBytes(32);
  // ok: javascript-hardcoded-crypto-key
  const c = crypto.createCipheriv("aes-256-gcm", key, randomBytes(12));
  return c.update(text);
}

export function param(value: string, passphrase: string) {
  // ok: javascript-hardcoded-crypto-key
  return CryptoJS.AES.encrypt(value, passphrase).toString();
}

export function forgeRsa(publicKey: any, key: string) {
  // ok: javascript-hardcoded-crypto-key
  return publicKey.encrypt(key, "RSAES-PKCS1-V1_5");
}

export function emptyIv() {
  // ok: javascript-hardcoded-crypto-key
  return crypto.createCipheriv("aes-256-gcm", config.key, "");
}

// ---- Adversarial cases (evasions and their safe twins)
import crypto, { createCipheriv, randomBytes, createHash, timingSafeEqual } from "crypto";

// ruleid: javascript-hardcoded-crypto-key
const s5 = crypto.createCipheriv("aes-256-cbc", "0123456789abcdef0123456789abcdef", iv);
// ruleid: javascript-hardcoded-crypto-key
const s6 = CryptoJS.AES.encrypt(data, "my-secret-passphrase").toString();
// ok: javascript-hardcoded-crypto-key
const s7 = crypto.createCipheriv("aes-256-cbc", Buffer.from(KEY_HEX, "hex"), iv);
