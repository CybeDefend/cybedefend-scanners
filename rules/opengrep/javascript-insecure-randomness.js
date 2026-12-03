// Annotated test file for javascript-insecure-randomness. Deliberately vulnerable: do not run.
const crypto = require("crypto");

function createReset(user) {
  // ruleid: javascript-insecure-randomness
  const resetToken = Math.random().toString(36).slice(2);
  return { user, resetToken };
}

function invite(user) {
  // ruleid: javascript-insecure-randomness
  user.apiKey = Math.random().toString(36).substring(2) + Date.now();
}

// ruleid: javascript-insecure-randomness
function generateToken() {
  return Math.random().toString(36).substr(2, 16);
}

// ruleid: javascript-insecure-randomness
const makeOtp = () => Math.floor(100000 + Math.random() * 900000);

function issue() {
  // ruleid: javascript-insecure-randomness
  return { csrf: Math.random().toString(16), id: 1 };
}

function legacy() {
  // ruleid: javascript-insecure-randomness
  return crypto.pseudoRandomBytes(16);
}

function createResetSafe(user) {
  // ok: javascript-insecure-randomness
  const resetToken = crypto.randomBytes(32).toString("hex");
  return { user, resetToken };
}

function jitter() {
  // ok: javascript-insecure-randomness
  const delay = Math.random() * 1000;
  return delay;
}

function pick(list) {
  // ok: javascript-insecure-randomness
  const tokenIndex = Math.floor(Math.random() * list.length);
  return list[tokenIndex];
}

function color() {
  // ok: javascript-insecure-randomness
  return { hue: Math.random() * 360 };
}

function generateId() {
  // ok: javascript-insecure-randomness
  return Math.random().toString(36).slice(2);
}

// ---- Adversarial cases (evasions and their safe twins)
import crypto, { createCipheriv, randomBytes, createHash, timingSafeEqual } from "crypto";

// ruleid: javascript-insecure-randomness
const resetToken = Math.random().toString(36).slice(2);
// ruleid: javascript-insecure-randomness
const sessionId = Math.floor(Math.random() * 1e16).toString(16);
// ruleid: javascript-insecure-randomness
user.otp = String(Math.floor(100000 + Math.random() * 900000));
// ok: javascript-insecure-randomness
const jitter = Math.random() * 100;
// ok: javascript-insecure-randomness
const color = COLORS[Math.floor(Math.random() * COLORS.length)];
// ok: javascript-insecure-randomness
const token = randomBytes(32).toString("hex");
// ok: javascript-insecure-randomness
const tokenBucketDelay = Math.random() * 50;
