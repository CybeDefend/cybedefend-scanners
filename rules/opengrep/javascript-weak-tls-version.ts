// Annotated test file for javascript-weak-tls-version. Deliberately vulnerable: do not run.
import https from "https";
import tls from "tls";

// ruleid: javascript-weak-tls-version
const socket = tls.connect({ host: "legacy.example.org", port: 443, minVersion: "TLSv1" });

// ruleid: javascript-weak-tls-version
const agent = new https.Agent({ keepAlive: true, minVersion: "TLSv1.1" });

const server = https.createServer({
  key: process.env.KEY,
  cert: process.env.CERT,
  // ruleid: javascript-weak-tls-version
  secureProtocol: "TLSv1_method",
});

// ruleid: javascript-weak-tls-version
tls.DEFAULT_MIN_VERSION = "TLSv1";

// ruleid: javascript-weak-tls-version
const capped = tls.createSecureContext({ maxVersion: "TLSv1.1" });

// ok: javascript-weak-tls-version
const modern = tls.connect({ host: "api.example.org", port: 443, minVersion: "TLSv1.2" });

// ok: javascript-weak-tls-version
const strict = new https.Agent({ minVersion: "TLSv1.3", maxVersion: "TLSv1.3" });

// ok: javascript-weak-tls-version
const negotiated = https.createServer({ secureProtocol: "TLS_method" });

// ok: javascript-weak-tls-version
const pkg = { name: "lib", minVersion: "1.0.0" };

export { socket, agent, server, capped, modern, strict, negotiated, pkg };

// ---- More shapes

// ruleid: javascript-weak-tls-version
const srv = https.createServer({ minVersion: "TLSv1", key: k, cert: c });
// ok: javascript-weak-tls-version
const srv2 = https.createServer({ minVersion: "TLSv1.2", key: k, cert: c });
