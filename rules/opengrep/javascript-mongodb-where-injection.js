// Annotated test file for javascript-mongodb-where-injection. Deliberately vulnerable: do not run.
const express = require("express");
const app = express();

app.get("/search", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  const docs = await db.collection("users").find({ $where: "this.name == '" + req.query.name + "'" }).toArray();
  res.json(docs);
});

app.get("/age", async (req, res) => {
  const expr = `this.age > ${req.query.min}`;
  // ruleid: javascript-mongodb-where-injection
  res.json(await User.find({ active: true, $where: expr }));
});

app.get("/mongoose-where", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  res.json(await User.find().$where("this.role == '" + req.query.role + "'"));
});

app.post("/fn", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  res.json(await db.collection("users").aggregate([{ $match: { $expr: { $function: { body: req.body.code, args: [], lang: "js" } } } }]).toArray());
});

app.get("/age-safe", async (req, res) => {
  // ok: javascript-mongodb-where-injection
  res.json(await User.find({ $where: "this.age > " + parseInt(req.query.min, 10) }));
});

app.get("/constant", async (req, res) => {
  // ok: javascript-mongodb-where-injection
  res.json(await User.find({ $where: "this.credits > this.debits" }));
});

app.get("/fn-where", async (req, res) => {
  // ok: javascript-mongodb-where-injection
  res.json(await User.find({ $where: function () { return this.a > this.b; } }));
});

app.get("/operators", async (req, res) => {
  // ok: javascript-mongodb-where-injection
  res.json(await User.find({ name: { $eq: String(req.query.name) } }));
});

// ---- Adversarial cases (evasions and their safe twins)

app.post("/m5", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  const r = await db.collection("orders").find({ $where: "this.owner == '" + req.body.owner + "'" }).toArray();
  res.json(r);
});
app.post("/m6", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  const r = await Order.find().$where(`this.total > ${req.query.min}`);
  res.json(r);
});
