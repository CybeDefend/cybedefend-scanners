// Annotated test file for javascript-helmet-protection-disabled. Deliberately vulnerable: do not run.
const express = require("express");
const helmet = require("helmet");
const fastify = require("fastify")();

const app = express();

// ruleid: javascript-helmet-protection-disabled
app.use(helmet({ contentSecurityPolicy: false }));

// ruleid: javascript-helmet-protection-disabled
app.use(helmet({ frameguard: false, hsts: { maxAge: 31536000 } }));

// ruleid: javascript-helmet-protection-disabled
app.use(helmet({ strictTransportSecurity: false }));

// ruleid: javascript-helmet-protection-disabled
fastify.register(require("@fastify/helmet"), { xContentTypeOptions: false });

// ok: javascript-helmet-protection-disabled
app.use(helmet());

// ok: javascript-helmet-protection-disabled
app.use(helmet({ crossOriginEmbedderPolicy: false, crossOriginResourcePolicy: { policy: "cross-origin" } }));

// ok: javascript-helmet-protection-disabled
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"] } }, frameguard: { action: "sameorigin" } }));

// ok: javascript-helmet-protection-disabled
fastify.register(require("@fastify/cors"), { credentials: false });

// ---- More shapes
import helmet from "helmet";

// ---- helmet / templates
// ruleid: javascript-helmet-protection-disabled
app2.use(helmet({ contentSecurityPolicy: false }));
// ruleid: javascript-helmet-protection-disabled
app2.use(helmet({ frameguard: false, hsts: false }));
// ok: javascript-helmet-protection-disabled
app2.use(helmet());
