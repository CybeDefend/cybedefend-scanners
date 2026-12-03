// Annotated test file for javascript-weak-crypto-key-size. Deliberately vulnerable: do not run.
const crypto = require("crypto");
const forge = require("node-forge");
const NodeRSA = require("node-rsa");

// ruleid: javascript-weak-crypto-key-size
const legacy = crypto.generateKeyPairSync("rsa", { modulusLength: 1024, publicKeyEncoding: { type: "spki", format: "pem" } });

// ruleid: javascript-weak-crypto-key-size
crypto.generateKeyPair("rsa", { modulusLength: 512 }, (err, pub, priv) => {});

// ruleid: javascript-weak-crypto-key-size
crypto.generateKeyPair("dsa", { modulusLength: 1024, divisorLength: 160 }, () => {});

// ruleid: javascript-weak-crypto-key-size
const dh = crypto.createDiffieHellman(1024);

// ruleid: javascript-weak-crypto-key-size
const group = crypto.getDiffieHellman("modp2");

// ruleid: javascript-weak-crypto-key-size
const keys = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });

// ruleid: javascript-weak-crypto-key-size
const keys2 = forge.pki.rsa.generateKeyPair(768);

// ruleid: javascript-weak-crypto-key-size
const nodeRsa = new NodeRSA({ b: 512 });

async function webcrypto() {
  // ruleid: javascript-weak-crypto-key-size
  return crypto.subtle.generateKey({ name: "RSA-OAEP", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["encrypt"]);
}

// ok: javascript-weak-crypto-key-size
const strong = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });

// ok: javascript-weak-crypto-key-size
const stronger = crypto.generateKeyPairSync("rsa", { modulusLength: 4096 });

// ok: javascript-weak-crypto-key-size
const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

// ok: javascript-weak-crypto-key-size
const dh14 = crypto.getDiffieHellman("modp14");

// ok: javascript-weak-crypto-key-size
const forgeOk = forge.pki.rsa.generateKeyPair({ bits: 3072 });

// The bit length comes from configuration: not judged here.
// ok: javascript-weak-crypto-key-size
const configured = crypto.generateKeyPairSync("rsa", { modulusLength: config.keyBits });

// ok: javascript-weak-crypto-key-size
const aesKey = crypto.randomBytes(32);

// ---- More shapes
import crypto from "crypto";

// ruleid: javascript-weak-crypto-key-size
crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
// ok: javascript-weak-crypto-key-size
crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
