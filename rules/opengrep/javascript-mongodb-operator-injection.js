// Annotated test file for javascript-mongodb-operator-injection. Deliberately vulnerable: do not run.
const express = require("express");
const { ObjectId } = require("mongodb");
const app = express();
app.use(express.json());

app.post("/login", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  res.json(Boolean(user));
});

app.post("/reset", async (req, res) => {
  const { token } = req.body;
  // ruleid: javascript-mongodb-operator-injection
  const row = await db.collection("resets").findOne({ token });
  res.json(row);
});

app.get("/items", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  const items = await Item.find(req.query);
  res.json(items);
});

app.post("/delete", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  await Item.deleteMany({ owner: req.user.id, $or: [{ tag: req.body.tag }] });
  res.end();
});

app.post("/login-safe", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ username: String(req.body.username) });
  res.json(Boolean(user));
});

app.post("/eq", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: { $eq: req.body.email } });
  res.json(user);
});

app.get("/by-id", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const doc = await db.collection("docs").findOne({ _id: new ObjectId(req.query.id) });
  res.json(doc);
});

app.post("/typed", async (req, res) => {
  const email = req.body.email;
  if (typeof email !== "string") return res.sendStatus(400);
  // ok: javascript-mongodb-operator-injection
  res.json(await User.findOne({ email }));
});

app.post("/schema", async (req, res) => {
  const body = loginSchema.parse(req.body);
  // ok: javascript-mongodb-operator-injection
  res.json(await User.findOne({ email: body.email }));
});

app.post("/sequelize", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  res.json(await Account.findOne({ where: { email: req.body.email } }));
});

app.get("/array", (req, res) => {
  // ok: javascript-mongodb-operator-injection
  res.json(products.find((p) => p.sku === req.query.sku));
});

app.get("/param/:id", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  res.json(await User.findOne({ slug: req.params.id }));
});

app.post("/update", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  await User.updateOne({ _id: req.user.id }, { $set: { bio: req.body.bio } });
  res.end();
});

app.post("/inbox", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  res.json(await posts.exists(req.body.object.id));
});

app.delete("/items", async (req, res) => {
  const service = new ItemsService(req.collection, { knex });
  // ok: javascript-mongodb-operator-injection
  await service.deleteMany(req.body);
  res.end();
});

app.post("/files", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  res.json(await this.filesService.findOne({ name: req.body.name }));
});

// Next.js App Router route handler: the JSON body can carry operator objects.
async function POST(request) {
  const { email, password } = await request.json();
  // ruleid: javascript-mongodb-operator-injection
  const user = await User.findOne({ email, password });
  return Response.json({ ok: !!user });
}

async function PATCH(request) {
  const body = await request.json();
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: String(body.email) });
  return Response.json({ ok: !!user });
}

// Hapi: request.payload is parsed JSON.
server.route({
  method: "POST",
  path: "/login",
  handler: async (request, h) => {
    // ruleid: javascript-mongodb-operator-injection
    return User.findOne({ username: request.payload.username });
  },
});

// AWS Lambda proxy integration
exports.handler = async (event) => {
  const body = JSON.parse(event.body);
  // ruleid: javascript-mongodb-operator-injection
  const item = await Item.findOne({ owner: body.owner });
  return { statusCode: 200, body: JSON.stringify(item) };
};

// Form fields are always strings.
async function action(request) {
  const form = await request.formData();
  const email = form.get("email");
  // ok: javascript-mongodb-operator-injection
  return User.findOne({ email });
}

// ---- Adversarial cases (evasions and their safe twins)

app.post("/m1", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: req.body.email, password: req.body.password });
  res.json(user);
});
app.post("/m2", async (req, res) => {
  const { username } = req.body;
  // ruleid: javascript-mongodb-operator-injection
  const user = await db.collection("users").findOne({ username });
  res.json(user);
});
app.get("/m3", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  const items = await Item.find(req.query);
  res.json(items);
});
app.post("/m4", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  await User.updateOne({ resetToken: req.body.token }, { password: hash });
});
app.post("/n1", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: String(req.body.email) });
  res.json(user);
});
app.post("/n2", async (req, res) => {
  if (typeof req.body.email !== "string") return res.sendStatus(400);
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: req.body.email });
  res.json(user);
});
app.get("/n3/:id", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ _id: req.params.id });
  res.json(user);
});
app.post("/n4", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email: { $eq: req.body.email } });
  res.json(user);
});
app.post("/n5", async (req, res) => {
  const { email } = loginSchema.parse(req.body);
  // ok: javascript-mongodb-operator-injection
  const user = await User.findOne({ email });
  res.json(user);
});
app.post("/n6", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  const user = await prisma.user.findFirst({ where: { email: req.body.email } });
  res.json(user);
});

// a handle whose name says it is a collection, legacy update()
app.patch("/r5/reviews", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  const result = await db.reviewsCollection.update({ _id: req.body.id }, { $set: { message: "edited" } }, { multi: true });
  res.json(result);
});
app.post("/r5/reviews/like", async (req, res) => {
  const id = req.body.id;
  // ruleid: javascript-mongodb-operator-injection
  const review = await db.reviewsCollection.findOne({ _id: id });
  res.json(review);
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-mongodb-operator-injection
  await User.findOne({ username: v });
}

app.get("/xfA", async (req, res) => {
  await xfSink(req.body.v, res);
});

function xfIdent(v) {
  return v;
}
function xfConst(v) {
  return "fixed";
}

app.get("/xfB", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  await User.findOne({ username: xfIdent(req.body.v) });
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-mongodb-operator-injection
  await User.findOne({ username: xfConst(req.body.v) });
});

async function xfClean(v, res) {
  const safe = String(v);
  // ok: javascript-mongodb-operator-injection
  await User.findOne({ username: safe });
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.body.v, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-mongodb-operator-injection
    await User.findOne({ username: v });
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.body.v, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-mongodb-operator-injection
  await User.findOne({ username: v });
}
async function xfOuter(v, res) {
  return xfInner(v, res);
}

app.get("/xfF", async (req, res) => {
  await xfOuter(req.body.v, res);
});

function xfRead(req) {
  return req.body.v;
}

app.get("/xfG", async (req, res) => {
  // ruleid: javascript-mongodb-operator-injection
  await User.findOne({ username: xfRead(req) });
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.body.v).then(async (pv) => {
    // ruleid: javascript-mongodb-operator-injection
    await User.findOne({ username: pv });
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-mongodb-operator-injection
    await User.findOne({ username: pv });
  });
});
