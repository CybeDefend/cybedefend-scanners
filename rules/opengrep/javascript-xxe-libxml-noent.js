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

// ---- Adversarial cases (evasions and their safe twins)
import { parseXml } from "libxmljs2";
import libxmljs from "libxmljs";

// ruleid: javascript-xxe-libxml-noent
const d1 = libxmljs.parseXml(req.body, { noent: true });
// ruleid: javascript-xxe-libxml-noent
const d2 = parseXml(xml, { noent: true, dtdload: true });
// ruleid: javascript-xxe-libxml-noent
const d3 = libxmljs.parseXmlString(xml, { replaceEntities: true });
// ok: javascript-xxe-libxml-noent
const d4 = libxmljs.parseXml(xml, { noent: false, nonet: true });
// ok: javascript-xxe-libxml-noent
const d5 = libxmljs.parseXml(xml);

// the SAX parser takes the same option
// ruleid: javascript-xxe-libxml-noent
const sax = new libxmljs.SaxParser({ noent: true });
// ok: javascript-xxe-libxml-noent
const saxSafe = new libxmljs.SaxParser({ noent: false });

