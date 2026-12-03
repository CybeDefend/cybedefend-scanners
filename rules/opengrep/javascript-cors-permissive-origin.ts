// Annotated test file for javascript-cors-permissive-origin. Deliberately vulnerable: do not run.
import express from "express";
import cors from "cors";
import { NestFactory } from "@nestjs/core";

const app = express();

// ruleid: javascript-cors-permissive-origin
app.use(cors({ origin: true, credentials: true }));

// ruleid: javascript-cors-permissive-origin
app.use(cors({ credentials: true, origin: (origin, cb) => cb(null, true) }));

// ruleid: javascript-cors-permissive-origin
app.use(cors({ origin: /example\.com/ }));

async function bootstrap() {
  const nest = await NestFactory.create(AppModule);
  // ruleid: javascript-cors-permissive-origin
  nest.enableCors({ origin: true, credentials: true, methods: ["GET", "POST"] });
}

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Credentials", "true");
  // ruleid: javascript-cors-permissive-origin
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  next();
});

// ok: javascript-cors-permissive-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));

// ok: javascript-cors-permissive-origin
app.use(cors({ origin: /^https:\/\/([a-z0-9-]+\.)?example\.com$/, credentials: true }));

// ok: javascript-cors-permissive-origin
app.use(cors({ origin: true }));

// ok: javascript-cors-permissive-origin
app.use(cors({ origin: "*" }));

async function bootstrapSafe() {
  const nest = await NestFactory.create(AppModule);
  // ok: javascript-cors-permissive-origin
  nest.enableCors({ origin: process.env.CORS_ORIGINS.split(","), credentials: true });
}

app.use((req, res, next) => {
  // ok: javascript-cors-permissive-origin
  res.setHeader("Access-Control-Allow-Origin", req.headers.origin);
  next();
});

async function bootstrapFactory() {
  // ruleid: javascript-cors-permissive-origin
  const nest = await NestFactory.create(AppModule, { cors: { origin: true, credentials: true } });
  return nest;
}

// ok: javascript-cors-permissive-origin
const settings = { origin: true, credentials: true };

// ---- Adversarial cases (evasions and their safe twins)
import https from "https";

// ruleid: javascript-cors-permissive-origin
app.use(cors({ origin: true, credentials: true }));
// ok: javascript-cors-permissive-origin
app.use(cors({ origin: ["https://app.example.com"], credentials: true }));
// ok: javascript-cors-permissive-origin
app.use(cors());
