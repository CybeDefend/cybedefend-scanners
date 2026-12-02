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
