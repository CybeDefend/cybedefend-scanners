// Annotated test file for javascript-express-reflected-xss. Deliberately vulnerable: do not run.
const express = require("express");
const escapeHtml = require("escape-html");
const app = express();

app.get("/hello", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send("<h1>Hello " + req.query.name + "</h1>");
});

app.get("/search", (req, res) => {
  const q = req.query.q;
  // ruleid: javascript-express-reflected-xss
  res.status(200).send(`<p>No results for ${q}</p>`);
});

app.get("/item/:id", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.status(404).send("Unknown item " + req.params.id);
});

app.get("/raw", (req, res) => {
  res.setHeader("Content-Type", "text/html");
  // ruleid: javascript-express-reflected-xss
  res.end("<div>" + req.query.msg + "</div>");
});

app.get("/echo", (req, res) => {
  // ruleid: javascript-express-reflected-xss
  res.send(req.query.text);
});

app.get("/hello-safe", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send("<h1>Hello " + escapeHtml(req.query.name) + "</h1>");
});

app.get("/json", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send({ query: req.query.q });
});

app.get("/json2", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.json({ message: "Unknown item " + req.params.id });
});

app.get("/text", (req, res) => {
  res.type("text/plain");
  // ok: javascript-express-reflected-xss
  res.send("You searched for " + req.query.q);
});

app.get("/text2", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.type("txt").send("You searched for " + req.query.q);
});

app.get("/count", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send(String(parseInt(req.query.n, 10) * 2));
});

app.get("/user/:id", async (req, res) => {
  const user = await Users.findById(req.params.id);
  // ok: javascript-express-reflected-xss
  res.send(user);
});

app.post("/echo-body", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.send(req.body);
});

app.get("/render", (req, res) => {
  // ok: javascript-express-reflected-xss
  res.render("search", { q: req.query.q });
});
