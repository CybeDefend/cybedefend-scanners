// Annotated test file for javascript-weak-password-hash. Deliberately vulnerable: do not run.
const crypto = require("crypto");
const md5 = require("md5");
const bcrypt = require("bcrypt");

function register(user, password) {
  // ruleid: javascript-weak-password-hash
  user.hash = crypto.createHash("md5").update(password).digest("hex");
}

function login(req) {
  // ruleid: javascript-weak-password-hash
  const digest = crypto.createHash("sha256").update(req.body.password + SALT).digest("hex");
  return digest;
}

function legacy(user) {
  // ruleid: javascript-weak-password-hash
  return md5(user.password);
}

function salted(password, salt) {
  // ruleid: javascript-weak-password-hash
  return crypto.createHmac("sha512", salt).update(password).digest("hex");
}

async function registerSafe(user, password) {
  // ok: javascript-weak-password-hash
  user.hash = await bcrypt.hash(password, 12);
}

function scrypt(password, salt) {
  // ok: javascript-weak-password-hash
  return crypto.scryptSync(password, salt, 64);
}

function etag(body) {
  // ok: javascript-weak-password-hash
  return crypto.createHash("md5").update(body).digest("hex");
}

function fingerprint(passwordPolicy) {
  // ok: javascript-weak-password-hash
  return crypto.createHash("sha256").update(JSON.stringify(passwordPolicy)).digest("hex");
}

async function preHash(password) {
  // ok: javascript-weak-password-hash
  const prehashed = crypto.createHash("sha512").update(password).digest("hex");
  return bcrypt.hash(prehashed, 12);
}
