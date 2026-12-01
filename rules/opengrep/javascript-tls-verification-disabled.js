// Annotated test file for javascript-tls-verification-disabled. Deliberately vulnerable: do not run.
const https = require("https");
const axios = require("axios");
const { Pool } = require("pg");
const tls = require("tls");

// ruleid: javascript-tls-verification-disabled
const agent = new https.Agent({ rejectUnauthorized: false });

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  // ruleid: javascript-tls-verification-disabled
  ssl: { rejectUnauthorized: false },
});

// ruleid: javascript-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

function legacyRequest(url, cb) {
  // ruleid: javascript-tls-verification-disabled
  request({ url, strictSSL: false }, cb);
}

function connect(host) {
  // ruleid: javascript-tls-verification-disabled
  return tls.connect({ host, port: 443, checkServerIdentity: () => undefined });
}

// ok: javascript-tls-verification-disabled
const strictAgent = new https.Agent({ rejectUnauthorized: true, ca: process.env.CA_CERT });

// ok: javascript-tls-verification-disabled
const pool2 = new Pool({ ssl: { ca: fs.readFileSync("/etc/ssl/rds-ca.pem").toString() } });

// ok: javascript-tls-verification-disabled
const configured = new https.Agent({ rejectUnauthorized: config.tls.verify });

// ok: javascript-tls-verification-disabled
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "1";
