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

// multer: the client-supplied original name chosen as the stored file name
const multer = require("multer");
const storage = multer.diskStorage({
  destination: UPLOADS,
  filename: (req, file, cb) => {
    // ruleid: javascript-path-traversal
    cb(null, file.originalname);
  },
});
const storage2 = multer.diskStorage({
  destination: UPLOADS,
  filename(req, file, cb) {
    // ruleid: javascript-path-traversal
    cb(null, Date.now() + "-" + file.originalname);
  },
});
const storage3 = multer.diskStorage({
  destination: UPLOADS,
  filename: function (req, file, cb) {
    // ok: javascript-path-traversal
    cb(null, crypto.randomUUID() + path.extname(path.basename(file.originalname)));
  },
});
const storage4 = multer.diskStorage({
  destination: UPLOADS,
  filename: (req, file, cb) => {
    // ok: javascript-path-traversal
    cb(null, path.basename(file.originalname));
  },
});

app.post("/upload-multer", upload.single("doc"), (req, res) => {
  // ruleid: javascript-path-traversal
  fs.renameSync(req.file.path, path.join(UPLOADS, req.file.originalname));
  res.end();
});

// express-fileupload
app.post("/upload-fu", (req, res) => {
  const doc = req.files.doc;
  // ruleid: javascript-path-traversal
  doc.mv(path.join(UPLOADS, doc.name), (err) => res.end());
});

app.post("/upload-fu-safe", (req, res) => {
  const doc = req.files.doc;
  // ok: javascript-path-traversal
  doc.mv(path.join(UPLOADS, crypto.randomUUID()), (err) => res.end());
});

// Next.js App Router route handler
async function GET(request, { params }) {
  // ruleid: javascript-path-traversal
  const data = await fsp.readFile(path.join(UPLOADS, params.file));
  return new Response(data);
}

// Remix resource route loader written as an arrow function
const loader = async ({ params }) => {
  // ruleid: javascript-path-traversal
  return new Response(fs.createReadStream(path.join(UPLOADS, params["*"])));
};

// Server Action with an uploaded file
async function saveAvatar(formData) {
  "use server";
  const file = formData.get("avatar");
  // todoruleid: javascript-path-traversal
  await fsp.writeFile(path.join(UPLOADS, file.name), Buffer.from(await file.arrayBuffer()));
}

// NestJS uploaded file
class FilesController {
  @Post("upload")
  @UseInterceptors(FileInterceptor("file"))
  async upload(@UploadedFile() file) {
    // ruleid: javascript-path-traversal
    await fsp.writeFile(path.join(UPLOADS, file.originalname), file.buffer);
  }
}

app.get("/await-read", async (req, res) => {
  // ruleid: javascript-path-traversal
  const data = await fsp.readFile(path.join(UPLOADS, req.query.file));
  res.send(data);
});

// multer's stored path is chosen by the server, not by the client.
app.post("/avatar-tmp", upload.single("avatar"), async (req, res) => {
  // ok: javascript-path-traversal
  const input = await fsp.readFile(req.file.path);
  // ok: javascript-path-traversal
  await fsp.unlink(req.file.path);
  res.send(input.length);
});

app.post("/fu-tmp", async (req, res) => {
  const doc = req.files.doc;
  // ok: javascript-path-traversal
  const data = await fsp.readFile(doc.tempFilePath);
  res.send(data.length);
});

app.post("/body-path", async (req, res) => {
  // ruleid: javascript-path-traversal
  const data = await fsp.readFile(req.body.file.path);
  res.send(data);
});

function serveFixtures(root) {
  return http.createServer((req, res) => {
    const urlPath = decodeURIComponent((req.url || "/").split("?")[0]);
    const filePath = path.resolve(root, urlPath.replace(/^\/+/, ""));
    const inRoot = filePath === root || filePath.startsWith(root + path.sep);
    if (!inRoot) {
      res.writeHead(403);
      return res.end();
    }
    // ok: javascript-path-traversal
    fs.createReadStream(filePath).pipe(res);
  });
}

async function sendSavedRequest(item, collectionPath) {
  const request = item?.request;
  let filePath = request.body.file;
  filePath = path.join(collectionPath, filePath);
  // ok: javascript-path-traversal
  return fs.readFileSync(filePath);
}

async function sendDraftRequest(item) {
  const request = item.draft ? item.draft.request : item.request;
  // ok: javascript-path-traversal
  return fs.createReadStream(request.body.filePath);
}

function koaAlias(ctx) {
  const request = ctx.request;
  // ruleid: javascript-path-traversal
  return fs.readFileSync(request.body.path);
}
