// Annotated test file for javascript-xxe-libxml-noent. Deliberately vulnerable: do not run.
const libxmljs = require("libxmljs");
const express = require("express");
const app = express();

app.post("/import", (req, res) => {
  // ruleid: javascript-xxe-libxml-noent
  const doc = libxmljs.parseXml(req.body, { noent: true });
  res.json(doc.root().name());
});

function parseFeed(xml) {
  // ruleid: javascript-xxe-libxml-noent
  return libxmljs.parseXmlString(xml, { noblanks: true, noent: true });
}

app.post("/import-safe", (req, res) => {
  // ok: javascript-xxe-libxml-noent
  const doc = libxmljs.parseXml(req.body, { noblanks: true });
  res.json(doc.root().name());
});

function parseDefault(xml) {
  // ok: javascript-xxe-libxml-noent
  return libxmljs.parseXml(xml);
}

function parseConstant() {
  // ok: javascript-xxe-libxml-noent
  return libxmljs.parseXml("<a>&amp;</a>", { noent: true });
}

function explicitOff(xml) {
  // ok: javascript-xxe-libxml-noent
  return libxmljs.parseXml(xml, { noent: false });
}
