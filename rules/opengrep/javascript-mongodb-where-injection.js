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

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + v + "'" });
}

app.get("/xfA", async (req, res) => {
  await xfSink(req.query.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + xfIdent(req.query.v) + "'" });
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + xfConst(req.query.v) + "'" });
});

async function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + safe + "'" });
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.query.v, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-mongodb-where-injection
    await User.find({ $where: "this.name == '" + v + "'" });
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.query.v, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + v + "'" });
}
async function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", async (req, res) => {
  await xfOuter(req.query.v, res);
});

function xfRead(req) {
  return req.query.v;
}

app.get("/xfG", async (req, res) => {
  // ruleid: javascript-mongodb-where-injection
  await User.find({ $where: "this.name == '" + xfRead(req) + "'" });
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.query.v).then(async (pv) => {
    // ruleid: javascript-mongodb-where-injection
    await User.find({ $where: "this.name == '" + pv + "'" });
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-mongodb-where-injection
    await User.find({ $where: "this.name == '" + pv + "'" });
  });
});
