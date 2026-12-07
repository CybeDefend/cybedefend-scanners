// Annotated test file for javascript-decompression-bomb. Deliberately vulnerable: do not run.
const zlib = require('zlib');
const { promisify } = require('util');
const { inflateSync, brotliDecompressSync } = require('node:zlib');
const pako = require('pako');
const { unzipSync } = require('fflate');
const express = require('express');

const app = express();
const MAX = 10 * 1024 * 1024;

app.post('/gz', express.raw(), (req, res) => {
  // ruleid: javascript-decompression-bomb
  const out = zlib.gunzipSync(req.body);
  res.send(out.length);
});

app.post('/inflate', express.raw(), (req, res) => {
  // ruleid: javascript-decompression-bomb
  const json = JSON.parse(inflateSync(req.body).toString());
  res.json(json);
});

app.post('/br', express.raw(), (req, res) => {
  const body = req.body;
  // ruleid: javascript-decompression-bomb
  const out = brotliDecompressSync(body, { flush: zlib.constants.BROTLI_OPERATION_FLUSH });
  res.send(out);
});

function callbackForm(buf, done) {
  // ruleid: javascript-decompression-bomb
  zlib.gunzip(buf, (err, out) => done(err, out));
}

async function promisified(buf) {
  const gunzip = promisify(zlib.gunzip);
  // ruleid: javascript-decompression-bomb
  return gunzip(buf);
}

function pakoForm(data) {
  // ruleid: javascript-decompression-bomb
  return pako.ungzip(data, { to: 'string' });
}

function fflateZip(upload) {
  // ruleid: javascript-decompression-bomb
  const files = unzipSync(new Uint8Array(upload));
  return Object.keys(files);
}

function bounded(buf) {
  // ok: javascript-decompression-bomb
  return zlib.gunzipSync(buf, { maxOutputLength: MAX });
}

function boundedCallback(buf, done) {
  // ok: javascript-decompression-bomb
  zlib.inflate(buf, { maxOutputLength: MAX }, done);
}

function boundedOptsVar(buf) {
  const opts = { maxOutputLength: MAX };
  // ok: javascript-decompression-bomb
  return inflateSync(buf, opts);
}

function fflateFiltered(upload) {
  let total = 0;
  // ok: javascript-decompression-bomb
  return unzipSync(upload, {
    filter: (file) => {
      total += file.originalSize;
      if (total > MAX) throw new Error('too large');
      return true;
    },
  });
}

function constant() {
  // ok: javascript-decompression-bomb
  return zlib.inflateSync(Buffer.from('eJzLSM3JyQcABiwCFQ==', 'base64'));
}

function compressOnly(buf) {
  // ok: javascript-decompression-bomb
  return zlib.gzipSync(buf);
}

function unrelatedInflate(widget, data) {
  // An application method that happens to be called inflate.
  // ok: javascript-decompression-bomb
  return widget.inflate(data);
}

function streaming(req, res) {
  // Streams keep memory bounded; not reported by this rule.
  // ok: javascript-decompression-bomb
  req.pipe(zlib.createGunzip()).pipe(res);
}

// ---- More shapes
import zlib from "zlib";

// ---- decompression
app2.post("/unpack", (req, res) => {
  // ruleid: javascript-decompression-bomb
  zlib.gunzip(req.body, (err, out) => res.send(out));
});
app2.post("/unpack2", (req, res) => {
  // ok: javascript-decompression-bomb
  zlib.gunzip(req.body, { maxOutputLength: 10 * 1024 * 1024 }, (err, out) => res.send(out));
});
