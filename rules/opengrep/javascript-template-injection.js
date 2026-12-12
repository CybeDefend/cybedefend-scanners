// Annotated test file for javascript-template-injection. Deliberately vulnerable: do not run.
const ejs = require("ejs");
const pug = require("pug");
const Handlebars = require("handlebars");
const nunjucks = require("nunjucks");
const _ = require("lodash");
const { template } = require("lodash");
const express = require("express");
const app = express();
const PAGE = "<h1>Hello <%= name %></h1>";

app.post("/preview", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(ejs.render(req.body.template, { user: req.user }));
});

app.get("/greet", (req, res) => {
  const tpl = "h1 Hello " + req.query.name;
  // ruleid: javascript-template-injection
  res.send(pug.render(tpl));
});

app.post("/email", (req, res) => {
  // ruleid: javascript-template-injection
  const fn = Handlebars.compile(req.body.subject);
  res.send(fn({}));
});

app.get("/nj", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(nunjucks.renderString(`Hello ${req.query.name}`, {}));
});

app.get("/lodash", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(_.template(req.query.t)({}));
});

app.get("/lodash2", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(template(req.query.t)({}));
});

app.get("/ejs-data", (req, res) => {
  // ok: javascript-template-injection
  res.send(ejs.render(PAGE, { name: req.query.name }));
});

app.get("/pug-data", (req, res) => {
  // ok: javascript-template-injection
  res.send(pug.render("h1= name", { name: req.query.name }));
});

app.get("/nj-data", (req, res) => {
  // ok: javascript-template-injection
  res.send(nunjucks.renderString("Hello {{ name }}", { name: req.query.name }));
});

app.get("/view", (req, res) => {
  // ok: javascript-template-injection
  res.render("profile", { name: req.query.name });
});

function compileStored(templateFromDisk) {
  // ok: javascript-template-injection
  return Handlebars.compile(templateFromDisk);
}

// ---- Adversarial cases (evasions and their safe twins)
import ejs from "ejs";
import Handlebars from "handlebars";
import pug from "pug";

app.post("/v7", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(ejs.render(req.body.template, { user }));
});
app.post("/v8", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(Handlebars.compile(req.body.tpl)({ user }));
});
app.post("/v9", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(pug.render("p Hello " + req.query.name));
});
app.post("/v10", (req, res) => {
  // ruleid: javascript-template-injection
  res.send(ejs.render("<p>" + req.query.name + "</p>"));
});
// ---- safe twins
app.post("/w1", (req, res) => {
  // ok: javascript-template-injection
  res.send(ejs.render("<p><%= name %></p>", { name: req.query.name }));
});
app.post("/w2", (req, res) => {
  // ok: javascript-template-injection
  res.render("profile", { name: req.query.name });
});
app.post("/w3", (req, res) => {
  // ok: javascript-template-injection
  res.send(Handlebars.compile(TEMPLATES.welcome)({ name: req.body.name }));
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-template-injection
  ejs.render(v, {});
}

app.get("/xfA", (req, res) => {
  xfSink(req.query.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", (req, res) => {
  // ruleid: javascript-template-injection
  ejs.render(xfIdent(req.query.v), {});
});

app.get("/xfC", (req, res) => {
  // ok: javascript-template-injection
  ejs.render(xfConst(req.query.v), {});
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-template-injection
  ejs.render(safe, {});
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-template-injection
    ejs.render(v, {});
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-template-injection
  ejs.render(v, {});
}
function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", (req, res) => {
  xfOuter(req.query.v, res);
});

function xfRead(req) {
  return req.query.v;
}

app.get("/xfG", (req, res) => {
  // ruleid: javascript-template-injection
  ejs.render(xfRead(req), {});
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-template-injection
    ejs.render(pv, {});
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-template-injection
    ejs.render(pv, {});
  });
});
