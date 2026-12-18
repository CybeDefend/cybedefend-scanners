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
    // multer originalname went through the multipart parser's basename(): no directory part
    // ok: javascript-path-traversal
    cb(null, file.originalname);
  },
});
const storage2 = multer.diskStorage({
  destination: UPLOADS,
  filename(req, file, cb) {
    // multer originalname went through the multipart parser's basename(): no directory part
    // ok: javascript-path-traversal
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
  // multer originalname went through the multipart parser's basename(): no directory part
  // ok: javascript-path-traversal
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
    // multer originalname went through the multipart parser's basename(): no directory part
    // ok: javascript-path-traversal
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

// ---- Adversarial cases (evasions and their safe twins)
import fs from "fs";
import path from "path";
import fsp from "node:fs/promises";
import { readFile, createReadStream } from "fs";
import { join, resolve, basename } from "path";
import sanitize from "sanitize-filename";

app.get("/a", (req, res) => {
  const { name } = req.query;
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(name));
});
app.get("/a2", (req, res) => {
  const { query: { file } } = req;
  // nested destructuring of the request object itself is not followed
  // todoruleid: javascript-path-traversal
  res.send(fs.readFileSync(file));
});
app.get("/a3", function (req, res) {
  const f = req.query["file"] || "x.txt";
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync("./data/" + f));
});
app.get("/a4", (req, res) => {
  const parts = [BASE, req.params.dir, req.params.file];
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(parts.join("/")));
});
app.get("/a5", (req, res) => {
  let p = "/srv/";
  p += req.query.f;
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/a6", (req, res) => {
  const p = req.query.f ? req.query.f : "default.txt";
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/a7", (req, res) => {
  const read = fs.readFileSync;
  // the sink reached through a variable that holds the function
  // todoruleid: javascript-path-traversal
  res.send(read(req.query.f));
});
app.get("/a8", async (req, res) => {
  const p = decodeURIComponent(req.params[0]);
  // ruleid: javascript-path-traversal
  res.send(await fs.promises.readFile(path.join(ROOT, p)));
});
app.post("/a9", (req, res) => {
  const opts = { file: req.body.file };
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(opts.file));
});
app.post("/a10", (req, res) => {
  const name = req.files.doc.name;
  // ruleid: javascript-path-traversal
  fs.writeFileSync(path.join(UPLOADS, name), req.files.doc.data);
});
app.post("/a11", upload.single("f"), (req, res) => {
  // ok: javascript-path-traversal
  fs.renameSync(req.file.path, path.join(UPLOADS, req.file.originalname));
});
app.get("/a12", (req, res) => {
  const p = path.normalize(req.query.f).replace(/^(\.\.[\/\\])+/, "");
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(path.join(ROOT, p)));
});
// ---------- Koa
router.get("/k1", async (ctx) => {
  // ruleid: javascript-path-traversal
  ctx.body = fs.readFileSync(ctx.request.query.f);
});
router.post("/k2", async (ctx) => {
  const { file } = ctx.request.body;
  // ruleid: javascript-path-traversal
  ctx.body = fs.readFileSync(file);
});
router.get("/k3/:name", async (ctx, next) => {
  // ruleid: javascript-path-traversal
  ctx.body = fs.createReadStream(path.join(DIR, ctx.params.name));
});
router.get("/k4", async (ctx) => {
  // ruleid: javascript-path-traversal
  ctx.body = fs.readFileSync(ctx.query.f);
});
// ---------- Fastify
fastify.get("/f1", async (request, reply) => {
  // ruleid: javascript-path-traversal
  return fs.readFileSync(request.query.f);
});
// ---------- Hono
hono.get("/h1", (c) => {
  const f = c.req.query("f");
  // ruleid: javascript-path-traversal
  return c.text(fs.readFileSync(f, "utf8"));
});
hono.get("/h2/:name", (c) => {
  // ruleid: javascript-path-traversal
  return c.text(fs.readFileSync(path.join(DIR, c.req.param("name")), "utf8"));
});
hono.post("/h3", async (c) => {
  const body = await c.req.json();
  // ruleid: javascript-path-traversal
  return c.text(fs.readFileSync(body.file, "utf8"));
});
hono.get("/h5", (c) => {
  const { f } = c.req.queries();
  // ruleid: javascript-path-traversal
  return c.text(fs.readFileSync(f[0], "utf8"));
});
// ---------- Next.js pages API
export default function handler(req, res) {
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(path.join(process.cwd(), req.query.file)));
}
// ---------- Remix
export async function loader({ request, params }) {
  const url = new URL(request.url);
  // ruleid: javascript-path-traversal
  return fs.readFileSync(url.searchParams.get("f"));
}
// ---------- SvelteKit (+server.ts)
export const OPTIONS = async ({ url }) => {
  // ruleid: javascript-path-traversal
  return new Response(fs.readFileSync(url.searchParams.get("f")));
};
export async function load(event) {
  // ruleid: javascript-path-traversal
  return { text: fs.readFileSync(path.join(DIR, event.params.slug), "utf8") };
}
export const actions = {
  default: async ({ request }) => {
    const data = await request.formData();
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, data.get("name")));
  },
  other: async (event) => {
    const data = await event.request.formData();
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, data.get("name")));
  },
};
// ---------- GraphQL resolvers
const resolvers = {
  Query: {
    file: (_, { name }) => {
      // ruleid: javascript-path-traversal
      return fs.readFileSync(path.join(DIR, name), "utf8");
    },
    file2: async (_parent, args, context) => {
      // ruleid: javascript-path-traversal
      return fs.readFileSync(path.join(DIR, args.name), "utf8");
    },
    file3: async (root, { input }, { user }) => {
      // ruleid: javascript-path-traversal
      return fs.readFileSync(path.join(DIR, input.name), "utf8");
    },
    file4(parent, args) {
      // ruleid: javascript-path-traversal
      return fs.readFileSync(path.join(DIR, args.name), "utf8");
    },
  },
};
// ---------- tRPC
export const fileRouter = router({
  read: publicProcedure.input(z.object({ name: z.string() })).query(({ input }) => {
    // ruleid: javascript-path-traversal
    return fs.readFileSync(path.join(DIR, input.name), "utf8");
  }),
  del: protectedProcedure.input(z.string()).mutation(async ({ input, ctx }) => {
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, input));
  }),
});
// ---------- AWS Lambda
export const lambda = async (event) => {
  const body = JSON.parse(event.body);
  // ruleid: javascript-path-traversal
  return fs.readFileSync("/tmp/" + body.name);
};
// ---------- raw node http
http.createServer((req, res) => {
  const u = new URL(req.url, "http://x");
  // ruleid: javascript-path-traversal
  fs.createReadStream(path.join(ROOT, u.pathname)).pipe(res);
});
http.createServer((req, res) => {
  const q = url.parse(req.url, true).query;
  // ruleid: javascript-path-traversal
  fs.createReadStream(path.join(ROOT, q.file)).pipe(res);
});
// ---------- WebSocket / socket.io messages
io.on("connection", (socket) => {
  socket.on("read", (msg) => {
    // websocket messages are not modelled as a request source
    // todoruleid: javascript-path-traversal
    socket.emit("data", fs.readFileSync(path.join(DIR, msg.name), "utf8"));
  });
});
app.get("/b1", (req, res) => {
  const { query, params } = req;
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(path.join(D, query.f)));
});
fastify.get("/f2b/:name", async function (request, reply) {
  const { name } = request.params;
  // ruleid: javascript-path-traversal
  return fs.readFileSync(`${ROOT}/${name}`);
});
// look-alikes that are not request handlers
items.reduce((_, { name }) => {
  // ok: javascript-path-traversal
  return fs.readFileSync(path.join(D, name));
}, null);
function onDomEvent(event) {
  // ok: javascript-path-traversal
  return fs.readFileSync(path.join(D, event.target.value));
}
app.get("/p1", (req, res) => {
  const p = resolve(BASE, req.query.f);
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/p2", (req, res) => {
  const p = join(BASE, req.query.f);
  // ruleid: javascript-path-traversal
  createReadStream(p).pipe(res);
});
app.get("/p3", async (req, res) => {
  // ruleid: javascript-path-traversal
  res.send(await fsp.readFile(`${BASE}/${req.params.name}.json`, "utf8"));
});
app.get("/p4", (req, res) => {
  // ruleid: javascript-path-traversal
  res.sendFile(path.join(__dirname, "public", req.params.file));
});
app.get("/p5", (req, res) => {
  // ruleid: javascript-path-traversal
  res.download("./exports/" + req.query.name);
});
app.get("/p6", (req, res) => {
  const p = path.join(BASE, req.query.f);
  if (!fs.existsSync(p)) return res.sendStatus(404);
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/p7", (req, res) => {
  // a replace that strips "../" once is bypassed with "....//"
  const clean = req.query.f.replace("../", "");
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, clean)));
});
app.get("/p8", (req, res) => {
  const p = path.join(BASE, req.query.f);
  // the check uses the raw input, not the resolved path
  if (p.endsWith(".png")) {
    // ruleid: javascript-path-traversal
    res.send(fs.readFileSync(p));
  }
});
app.delete("/p9", async (req, res) => {
  // ruleid: javascript-path-traversal
  await fsp.rm(path.join(UPLOADS, req.body.dir), { recursive: true });
});
app.get("/p11", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.mkdirSync(path.join(BASE, req.body.name), { recursive: true });
});
app.get("/p14", async (req, res) => {
  // ruleid: javascript-path-traversal
  res.send(await Bun.file(path.join(BASE, req.query.f)).text());
});
// ---- safe twins
app.get("/s1", (req, res) => {
  // ok: javascript-path-traversal
  res.sendFile(req.params.file, { root: PUBLIC_DIR });
});
app.get("/s2", (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  if (!p.startsWith(BASE + path.sep)) return res.sendStatus(403);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/s3", (req, res) => {
  const p = path.join(BASE, path.basename(req.query.f));
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/s4", (req, res) => {
  const p = path.resolve(BASE, req.query.f);
  const rel = path.relative(BASE, p);
  if (rel.startsWith("..") || path.isAbsolute(rel)) return res.sendStatus(403);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/s5", (req, res) => {
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, sanitize(req.query.f))));
});
app.get("/s6", (req, res) => {
  const id = Number(req.params.id);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, `${id}.json`)));
});
app.get("/s7", (req, res) => {
  if (!/^[a-zA-Z0-9_-]+$/.test(req.params.name)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, req.params.name + ".json")));
});
app.get("/s8", (req, res) => {
  const file = FILES[req.params.key];
  if (!file) return res.sendStatus(404);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(file));
});
app.get("/s9", async (req, res) => {
  const doc = await Document.findById(req.params.id);
  // ok: javascript-path-traversal
  res.sendFile(doc.storagePath);
});
app.post("/s10", upload.single("f"), (req, res) => {
  // ok: javascript-path-traversal
  fs.renameSync(req.file.path, path.join(UPLOADS, crypto.randomUUID() + ".bin"));
});
app.get("/s11", (req, res) => {
  const p = path.normalize(path.join(BASE, req.query.f));
  if (p.indexOf(BASE) !== 0) return res.sendStatus(403);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(p));
});
app.get("/s12", (req, res) => {
  const real = fs.realpathSync(path.join(BASE, req.query.f));
  if (!real.startsWith(BASE)) return res.sendStatus(403);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(real));
});
app.get("/s13", (req, res) => {
  if (req.query.f.includes("..") || req.query.f.includes("/")) return res.sendStatus(400);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, req.query.f)));
});
app.get("/s14", (req, res) => {
  const name = req.query.lang === "fr" ? "fr.json" : "en.json";
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, name)));
});
app.get("/s15", (req, res) => {
  if (!isUUID(req.params.id)) return res.sendStatus(400);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(BASE, req.params.id)));
});
app.get("/s16", (req, res) => {
  // ok: javascript-path-traversal
  fs.writeFileSync(path.join(LOGS, "requests.log"), JSON.stringify(req.query));
});
app.get("/s17", (req, res) => {
  const hash = crypto.createHash("sha256").update(req.query.url).digest("hex");
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(CACHE, hash)));
});
export const r = router({
  a: protectedProcedure.input(z.string()).mutation(async ({ input, ctx }) => {
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, input));
  }),
  b: protectedProcedure.input(z.string()).mutation(({ input, ctx }) => {
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, input));
  }),
  c: protectedProcedure.input(z.string()).mutation(async ({ input }) => {
    // ruleid: javascript-path-traversal
    return fs.readFileSync(path.join(DIR, input));
  }),
  d: protectedProcedure.input(z.object({ n: z.string() })).mutation(async ({ input, ctx }) => {
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, input.n));
  }),
  e: protectedProcedure.mutation(async ({ input, ctx }) => {
    // ruleid: javascript-path-traversal
    fs.unlinkSync(path.join(DIR, input));
  }),
});

// an Express handler that destructures the request in its signature
function serveStored({ params, query }, res, next) {
  const file = params.file;
  // ruleid: javascript-path-traversal
  res.sendFile(path.resolve("ftp/", file));
}
function serveStoredSafe({ params }, res, next) {
  // ok: javascript-path-traversal
  res.sendFile(path.basename(params.file), { root: FTP_DIR });
}
// the same parameter shape on a function that is not a handler
function describeItem({ params, label }, index) {
  // ok: javascript-path-traversal
  return fs.readFileSync(path.join(TEMPLATES, "item.html"), "utf8") + label + index;
}
// the containment check written inside a longer condition
app.get("/r5/guarded", (req, res) => {
  const target = path.resolve(BASE, String(req.query.name));
  if (!req.query.name || !target.startsWith(BASE + path.sep)) return res.sendStatus(404);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(target));
});
// a flag computed first, then tested
app.get("/r5/flag", (req, res) => {
  const target = path.resolve(BASE, String(req.query.name));
  const inside = target === BASE || target.startsWith(BASE + path.sep);
  if (!inside) return res.sendStatus(404);
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(target));
});
// a suffix test says nothing about the directory
app.get("/r5/suffix", (req, res) => {
  if (!/\.png$/.test(req.query.name)) return res.sendStatus(400);
  const target = path.join(BASE, req.query.name);
  // todoruleid: javascript-path-traversal
  res.send(fs.readFileSync(target));
});

// the resolver parameter shape on ordinary functions and on a service worker
async function signManifest(root, { out, manifest }, io) {
  // ok: javascript-path-traversal
  await fs.promises.writeFile(path.join(root, out), manifest);
}
self.addEventListener("fetch", (event) => {
  // ok: javascript-path-traversal
  event.respondWith(caches.match(event.request).then((hit) => hit || fs.readFileSync(path.join(CACHE_DIR, "offline.html"))));
});

// Next.js Server Actions: every exported function below is a public endpoint.
"use server";
export async function removeUpload(name) {
  // ruleid: javascript-path-traversal
  fs.unlinkSync(path.join(UPLOADS, name));
}
export const readUpload = async (name) => {
  const target = path.join(UPLOADS, name);
  // ruleid: javascript-path-traversal
  return fs.readFileSync(target);
};
async function notExported(name) {
  // ok: javascript-path-traversal
  fs.unlinkSync(path.join(UPLOADS, name));
}

// multer file object destructured from the request: its path is server-side.
async function destructuredUploadOk(req, res) {
  const { file } = req;
  // ok: javascript-path-traversal
  const stream = fs.createReadStream(file.path);
  res.send(await consume(stream));
}

async function destructuredUploadBodyBad(req, res) {
  const { body } = req;
  // ruleid: javascript-path-traversal
  const stream = fs.createReadStream(body.path);
  res.send(await consume(stream));
}

// The resolved path is checked against the base directory by a helper that
// takes the base first (real case: a mock server's templated file path).
const isPathInsideBase = (basePath, candidatePath) => {
  const rel = path.relative(basePath, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};
app.get("/files/contained", (req, res) => {
  const resolved = path.resolve(BASE_DIR, req.query.file);
  if (!isPathInsideBase(BASE_DIR, resolved)) {
    throw new Error("outside of the base directory");
  }
  // ok: javascript-path-traversal
  fs.createReadStream(resolved).pipe(res);
});
app.get("/files/uncontained", (req, res) => {
  const resolved = path.resolve(BASE_DIR, req.query.file);
  // ruleid: javascript-path-traversal
  fs.createReadStream(resolved).pipe(res);
});

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

function xfSink(v, res) {
  // ruleid: javascript-path-traversal
  fs.readFileSync(v);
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
  // ruleid: javascript-path-traversal
  fs.readFileSync(xfIdent(req.query.v));
});

app.get("/xfC", (req, res) => {
  // ok: javascript-path-traversal
  fs.readFileSync(xfConst(req.query.v));
});

function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-path-traversal
  fs.readFileSync(safe);
}

app.get("/xfD", (req, res) => {
  xfClean(req.query.v, res);
});

class XfRunner {
  run(v, res) {
    // ruleid: javascript-path-traversal
    fs.readFileSync(v);
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", (req, res) => {
  xfRunner.run(req.query.v, res);
});

function xfInner(v, res) {
  // ruleid: javascript-path-traversal
  fs.readFileSync(v);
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
  // ruleid: javascript-path-traversal
  fs.readFileSync(xfRead(req));
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", (req, res) => {
  xfLoad(req.query.v).then((pv) => {
    // ruleid: javascript-path-traversal
    fs.readFileSync(pv);
  });
});

app.get("/xfQ", (req, res) => {
  Promise.resolve("fixed").then((pv) => {
    // ok: javascript-path-traversal
    fs.readFileSync(pv);
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-path-traversal
  fs.readFileSync(r.query.v);
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-path-traversal
  fs.readFileSync(v);
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-path-traversal
  fs.readFileSync(err.body);
});

function p2Worker(job, done, res) {
  // ok: javascript-path-traversal
  fs.readFileSync(job.body);
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-path-traversal
  fs.readFileSync(body.v);
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-path-traversal
  fs.readFileSync(v);
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-path-traversal
  fs.readFileSync(req.path);
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-path-traversal
    fs.readFileSync(chunk.toString());
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-path-traversal
    fs.readFileSync(it.v);
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-path-traversal
    fs.readFileSync(it);
  });
});

// Pass 2: a message received on a socket, the request of a gRPC call.
wss.on("connection", (ws) => {
  ws.on("message", (data) => {
    const m = JSON.parse(data);
    // ruleid: javascript-path-traversal
    fs.readFileSync(m.v);
  });
  ws.on("close", (code) => {
    // ok: javascript-path-traversal
    fs.readFileSync(code);
  });
});

io.on("connection", (socket) => {
  socket.on("join", async (room, ack) => {
    // ruleid: javascript-path-traversal
    fs.readFileSync(room);
  });
});

// any emitter is not a socket
jobs.on("message", (m) => {
  // ok: javascript-path-traversal
  fs.readFileSync(m);
});

function p2GrpcGet(call, callback) {
  // ruleid: javascript-path-traversal
  fs.readFileSync(call.request.name);
}

function p2Phone(call, number) {
  // ok: javascript-path-traversal
  fs.readFileSync(call.request.name);
}

// Pass 2: the input of a Backstage scaffolder action, the parameters of a
// NocoBase resource action.
const p2Action = createTemplateAction({
  id: "docs:write",
  async handler(ctx) {
    const { target } = ctx.input;
    // ruleid: javascript-path-traversal
    fs.writeFileSync(`${ctx.workspacePath}/${target}`, "x");
    // ok: javascript-path-traversal
    fs.writeFileSync(`${ctx.workspacePath}/index.md`, "x");
  },
});

const p2Task = createTask({
  async handler(ctx) {
    // ok: javascript-path-traversal
    fs.writeFileSync(ctx.input.target, "x");
  },
});

async function p2ListAction(ctx, next) {
  const { filter } = ctx.action.params;
  // ruleid: javascript-path-traversal
  fs.readFileSync(filter.file);
  await next();
}

// Pass 2: the extension of an uploaded name holds no separator.
app.post("/p2ext", (req, res) => {
  const ext = path.extname(req.body.name).toLowerCase();
  // ok: javascript-path-traversal
  fs.writeFileSync(path.join(UPLOADS, "avatar" + ext), req.body.data);
  // ruleid: javascript-path-traversal
  fs.writeFileSync(path.join(UPLOADS, req.body.name), "x");
});

// Pass 3: tRPC options object and h3 / Nuxt request helpers.
export const p3Router = t.router({
  file: t.procedure.input(z.string()).query(async (opts) => {
    // ruleid: javascript-path-traversal
    return fs.readFileSync("/data/" + opts.input, "utf8");
  }),
  version: t.procedure.input(z.string()).query(async (opts) => {
    // ok: javascript-path-traversal
    return fs.readFileSync("/data/" + opts.ctx.release + ".txt", "utf8");
  }),
});

export default defineEventHandler(async (event) => {
  const q = getQuery(event);
  // ruleid: javascript-path-traversal
  fs.readFileSync("/data/" + q.name, "utf8");
  const settings = useRuntimeConfig(event);
  // ok: javascript-path-traversal
  return fs.readFileSync("/data/" + settings.banner, "utf8");
});

// Backstage's resolveSafeChildPath(base, path) throws when the path leaves base.
app.post("/p3backstage", async (req, res) => {
  const workspace = "/tmp/ws";
  // ok: javascript-path-traversal
  await fs.promises.writeFile(resolveSafeChildPath(workspace, req.body.file), "x");
  // ruleid: javascript-path-traversal
  await fs.promises.writeFile(`${workspace}/${req.body.file}`, "x");
});

// Pass 3: the file system module under another name, or required in place.
const fileSystem = require("node:fs/promises");

app.get("/p3fsalias", async (req, res) => {
  // ruleid: javascript-path-traversal
  res.send(await fileSystem.readFile(req.query.name, "utf8"));
  // ruleid: javascript-path-traversal
  require("fs").unlinkSync(req.query.name);
  // ok: javascript-path-traversal
  res.send(await fileSystem.readFile("/srv/static/index.html", "utf8"));
});


// Pass 3: the path of the request URL.
app.use("/files", (req, res) => {
  const fid = decodeURIComponent(req.path.substring(1));
  // ruleid: javascript-path-traversal
  res.send(fs.readFileSync(path.join(UPLOADS, fid)));
  // ok: javascript-path-traversal
  res.send(fs.readFileSync(path.join(UPLOADS, path.basename(fid))));
});

// Pass 4: the containment check in a guard of several statements that
// combines it with another test, and the name resolved in place.
app.post("/p4/upload", (req, res) => {
  const destinationDir = path.resolve(UPLOADS, `_${req.body.destination}`);
  const resolvedBase = path.resolve(UPLOADS);
  if (destinationDir !== resolvedBase && !destinationDir.startsWith(resolvedBase + path.sep)) {
    res.status(400).json({ error: "invalid_destination" });
    return;
  }
  // ok: javascript-path-traversal
  fs.writeFileSync(path.join(destinationDir, "data.bin"), "x");
});

app.post("/p4/upload-unchecked", (req, res) => {
  const destinationDir = path.resolve(UPLOADS, `_${req.body.destination}`);
  const resolvedBase = path.resolve(UPLOADS);
  if (destinationDir !== resolvedBase && !destinationDir.startsWith(resolvedBase + path.sep)) {
    console.warn("outside of the upload folder");
  }
  // ruleid: javascript-path-traversal
  fs.writeFileSync(path.join(destinationDir, "data.bin"), "x");
});

app.get("/p4/backup/:filename", (req, res) => {
  const { filename } = req.params;
  if (!isRoot || !(path.resolve(BACKUPS, filename).startsWith(BACKUPS + path.sep) && filename.endsWith(".zip"))) {
    res.redirect("/admin/backup");
    return;
  }
  // ok: javascript-path-traversal
  res.download(path.join(BACKUPS, filename), filename);
});

app.get("/p4/backup-prefix/:filename", (req, res) => {
  const { filename } = req.params;
  if (!isRoot || !(filename.startsWith(BACKUP_PREFIX) && filename.endsWith(".zip"))) {
    res.redirect("/admin/backup");
    return;
  }
  // ruleid: javascript-path-traversal
  res.download(path.join(BACKUPS, filename), filename);
});
