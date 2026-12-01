// Annotated test file for javascript-path-traversal. Deliberately vulnerable: do not run.
const fs = require("fs");
const fsp = require("fs/promises");
const { createReadStream } = require("node:fs");
const path = require("path");
const express = require("express");
const app = express();
const UPLOADS = path.join(__dirname, "uploads");

app.get("/file", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.readFile(path.join(UPLOADS, req.query.name), (err, data) => res.send(data));
});

app.get("/stream/:name", (req, res) => {
  const file = path.resolve(UPLOADS, req.params.name);
  // ruleid: javascript-path-traversal
  createReadStream(file).pipe(res);
});

app.delete("/file", async (req, res) => {
  const { name } = req.body;
  // ruleid: javascript-path-traversal
  await fsp.unlink(`${UPLOADS}/${name}`);
  res.sendStatus(204);
});

app.post("/save", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.writeFileSync(UPLOADS + "/" + req.body.filename, req.body.content);
  res.end();
});

app.post("/move", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.renameSync(path.join(UPLOADS, "tmp.bin"), path.join(UPLOADS, req.body.target));
  res.end();
});

app.get("/download", (req, res) => {
  // ruleid: javascript-path-traversal
  res.sendFile(path.join(__dirname, "public", req.query.file));
});

app.get("/dl", (req, res) => {
  // ruleid: javascript-path-traversal
  res.download(UPLOADS + "/" + req.query.file, "report.pdf");
});

app.get("/root", (req, res) => {
  // ok: javascript-path-traversal
  res.sendFile(req.query.file, { root: UPLOADS });
});

app.get("/basename", (req, res) => {
  const name = path.basename(req.query.name);
  // ok: javascript-path-traversal
  fs.readFile(path.join(UPLOADS, name), (err, data) => res.send(data));
});

app.get("/checked", (req, res) => {
  const target = path.resolve(UPLOADS, req.query.name);
  if (!target.startsWith(UPLOADS + path.sep)) return res.sendStatus(403);
  // ok: javascript-path-traversal
  fs.readFile(target, (err, data) => res.send(data));
});

app.get("/pattern", (req, res) => {
  const id = req.query.id;
  if (!/^[a-f0-9]{24}$/.test(id)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  fs.readFile(path.join(UPLOADS, id + ".json"), (err, data) => res.send(data));
});

app.get("/allowlist", (req, res) => {
  const lang = req.query.lang;
  if (!["en", "fr", "de"].includes(lang)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  res.sendFile(path.join(__dirname, "i18n", lang + ".json"));
});

app.post("/write-data", (req, res) => {
  // ok: javascript-path-traversal
  fs.writeFileSync(path.join(UPLOADS, "last.json"), JSON.stringify(req.body));
  res.end();
});

app.get("/page/:n", (req, res) => {
  // ok: javascript-path-traversal
  fs.readFile(path.join(UPLOADS, `page-${Number(req.params.n)}.html`), (e, d) => res.send(d));
});

function readTemplate(name) {
  // ok: javascript-path-traversal
  return fs.readFileSync(path.join(__dirname, "templates", name));
}

app.get("/cache", (req, res) => {
  const cache = new Map();
  // ok: javascript-path-traversal
  res.json(cache.get(req.query.key));
});

const themeNamePattern = /^[a-z0-9-]+$/;
app.get("/theme/:theme", (req, res) => {
  const theme = req.params.theme;
  if (!themeNamePattern.test(theme)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  fs.readFile(path.join(THEMES, theme, "theme.json"), (e, d) => res.send(d));
});


app.get("/theme2/:theme", (req, res) => {
  if (!themeNamePattern.test(req.params.theme)) throw new Error("invalid theme");
  // ok: javascript-path-traversal
  fs.readFile(path.join(THEMES, req.params.theme, "theme.json"), (e, d) => res.send(d));
});

app.get("/emoji/:shortcode/:hostname", async (req, res) => {
  const { shortcode, hostname } = req.params;
  let metadata = await emoji.getEmoji(shortcode, hostname);
  let filePath = metadata.localPath;
  try {
    await fsp.access(filePath);
  } catch {
    metadata = await emoji.cacheEmoji({ name: shortcode, icon: { url: metadata.remoteUrl } });
    filePath = metadata.localPath;
  }
  // ok: javascript-path-traversal
  createReadStream(filePath).pipe(res);
});

app.get("/attachment/:id", async (req, res) => {
  const row = await knex("attachments").where({ id: req.params.id }).first();
  // ok: javascript-path-traversal
  res.sendFile(row.storagePath);
});

app.get("/cached/:key", async (req, res) => {
  const meta = await redis.get(req.params.key);
  // ok: javascript-path-traversal
  fs.readFile(meta, (e, d) => res.send(d));
  // ruleid: javascript-path-traversal
  fs.readFile(path.join(UPLOADS, req.params.key), (e, d) => res.send(d));
});

app.get("/body-file", async (req, res) => {
  const body = await req.json();
  // ruleid: javascript-path-traversal
  fs.readFile(body.file, (e, d) => res.send(d));
});
