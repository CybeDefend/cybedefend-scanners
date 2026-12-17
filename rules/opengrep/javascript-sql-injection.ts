// Annotated test file for javascript-sql-injection. Deliberately vulnerable: do not run.
import express from "express";
import mysql from "mysql2/promise";
import { Pool } from "pg";
import { Controller, Get, Param, ParseIntPipe, Query, Body, Post } from "@nestjs/common";
import { DataSource, Repository } from "typeorm";
import { PrismaClient, Prisma } from "@prisma/client";
import knexFactory from "knex";

const app = express();
const pool = new Pool();
const prisma = new PrismaClient();
const knex = knexFactory({ client: "pg" });

app.get("/users", async (req, res) => {
  const conn = await mysql.createConnection({});
  // ruleid: javascript-sql-injection
  const [rows] = await conn.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");
  res.json(rows);
});

app.get("/orders", async (req, res) => {
  const sort = req.query.sort;
  const sql = `SELECT * FROM orders ORDER BY ${sort}`;
  // ruleid: javascript-sql-injection
  const result = await pool.query(sql);
  res.json(result.rows);
});

app.post("/search", async (req, res) => {
  // ruleid: javascript-sql-injection
  const result = await pool.query({ text: "SELECT * FROM t WHERE a = '" + req.body.a + "'" });
  res.json(result.rows);
});

app.get("/sequelize", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await sequelize.query(`SELECT * FROM items WHERE tag = '${req.query.tag}'`);
  res.json(rows);
});

app.get("/sequelize-literal", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await Item.findAll({ where: sequelize.literal("price > " + req.query.min) });
  res.json(rows);
});

app.get("/knex", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await knex("users").whereRaw(`email = '${req.query.email}'`);
  res.json(rows);
});

app.get("/knex-raw", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await knex.raw("SELECT * FROM users WHERE id = " + req.params.id);
  res.json(rows);
});

app.get("/prisma", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM "User" WHERE email = '${req.query.email}'`);
  res.json(rows);
});

app.get("/sqlite", (req, res) => {
  // ruleid: javascript-sql-injection
  db.all("SELECT * FROM notes WHERE owner = '" + req.cookies.user + "'", (e, rows) => res.json(rows));
});

@Controller("accounts")
export class AccountsController {
  constructor(private readonly dataSource: DataSource, private readonly repo: Repository<Account>) {}

  @Get("search")
  search(@Query("q") q: string) {
    // ruleid: javascript-sql-injection
    return this.dataSource.query(`SELECT * FROM account WHERE name LIKE '%${q}%'`);
  }

  @Post("filter")
  filter(@Body() dto: FilterDto) {
    return this.repo
      .createQueryBuilder("a")
      // ruleid: javascript-sql-injection
      .where("a.status = '" + dto.status + "'")
      .getMany();
  }

  @Get(":id")
  byId(@Param("id", ParseIntPipe) id: number) {
    // ok: javascript-sql-injection
    return this.dataSource.query("SELECT * FROM account WHERE id = " + id);
  }

  @Post("filter-safe")
  filterSafe(@Body() dto: FilterDto) {
    // ok: javascript-sql-injection
    return this.repo.createQueryBuilder("a").where("a.status = :status", { status: dto.status }).getMany();
  }
}

app.get("/bound", async (req, res) => {
  const conn = await mysql.createConnection({});
  // ok: javascript-sql-injection
  const [rows] = await conn.execute("SELECT * FROM users WHERE name = ?", [req.query.name]);
  res.json(rows);
});

app.get("/pg-bound", async (req, res) => {
  // ok: javascript-sql-injection
  const result = await pool.query({ text: "SELECT * FROM t WHERE a = $1", values: [req.query.a] });
  res.json(result.rows);
});

app.get("/knex-bound", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await knex.raw("SELECT * FROM users WHERE id = ?", [req.params.id]);
  res.json(rows);
});

app.get("/knex-builder", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await knex("users").where("email", req.query.email).orderBy(req.query.sort);
  res.json(rows);
});

app.get("/prisma-tagged", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await prisma.$queryRaw`SELECT * FROM "User" WHERE email = ${req.query.email}`;
  res.json(rows);
});

app.get("/int", async (req, res) => {
  const limit = parseInt(req.query.limit as string, 10);
  // ok: javascript-sql-injection
  const result = await pool.query("SELECT * FROM t LIMIT " + limit);
  res.json(result.rows);
});

app.get("/escaped", async (req, res) => {
  const conn = await mysql.createConnection({});
  // ok: javascript-sql-injection
  const [rows] = await conn.query("SELECT * FROM users WHERE name = " + conn.escape(req.query.name));
  res.json(rows);
});

app.get("/sort", async (req, res) => {
  const column = req.query.sort;
  if (!["name", "created_at"].includes(column)) return res.sendStatus(400);
  // ok: javascript-sql-injection
  const result = await pool.query(`SELECT * FROM t ORDER BY ${column}`);
  res.json(result.rows);
});

app.post("/graphql", async (req, res) => {
  // ok: javascript-sql-injection
  const data = await apollo.query({ query: GET_USER, variables: { id: req.body.id } });
  res.json(data);
});

app.get("/regex", (req, res) => {
  // ok: javascript-sql-injection
  res.json(/^\d+$/.exec(req.query.id));
});

function report(tableName) {
  // ok: javascript-sql-injection
  return pool.query("SELECT count(*) FROM " + tableName);
}

app.get("/webfinger", async (req, res) => {
  // ok: javascript-sql-injection
  res.json(await activitypub.helpers.query(req.query.handle));
});

app.get("/stored-filter/:id", async (req, res) => {
  const saved = await prisma.savedFilter.findUnique({ where: { id: req.params.id } });
  // ok: javascript-sql-injection
  const rows = await pool.query("SELECT * FROM items WHERE " + saved.whereClause);
  // ruleid: javascript-sql-injection
  const more = await pool.query("SELECT * FROM items WHERE name = '" + req.params.id + "'");
  res.json([rows, more]);
});

// Next.js App Router route handler: route segment params and search params
export async function GET(request: NextRequest, { params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params;
  // ruleid: javascript-sql-injection
  const rows = await pool.query(`SELECT * FROM posts WHERE slug = '${slug}'`);
  const q = request.nextUrl.searchParams.get("q");
  // ruleid: javascript-sql-injection
  const found = await prisma.$queryRawUnsafe(`SELECT * FROM posts WHERE title LIKE '%${q}%'`);
  return Response.json({ rows, found });
}

export async function DELETE(request: Request, { params }) {
  // ok: javascript-sql-injection
  await pool.query("DELETE FROM posts WHERE id = $1", [params.id]);
  return new Response(null, { status: 204 });
}

// Next.js page (server component) props
export default async function SearchPage({ searchParams }: { searchParams: { q?: string } }) {
  // ruleid: javascript-sql-injection
  const rows = await db.query("SELECT * FROM products WHERE name LIKE '%" + searchParams.q + "%'");
  return rows;
}

// Server Action receiving a form
export async function createTag(formData: FormData) {
  "use server";
  const name = formData.get("name");
  // ruleid: javascript-sql-injection
  await db.execute(`INSERT INTO tags (name) VALUES ('${name}')`);
  // ok: javascript-sql-injection
  await db.execute("INSERT INTO tags (name) VALUES (?)", [name]);
}

// Remix / React Router loader
export async function loader({ request, params }: LoaderFunctionArgs) {
  const sort = new URL(request.url).searchParams.get("sort");
  // ruleid: javascript-sql-injection
  const list = await knex.raw(`SELECT * FROM notes WHERE owner = '${params.userId}' ORDER BY ${sort}`);
  return json(list);
}

// SvelteKit server load
export const load = async function load({ url, locals }) {
  const tag = url.searchParams.get("tag");
  // ruleid: javascript-sql-injection
  const posts = await sql.unsafe(`SELECT * FROM posts WHERE tag = '${tag}'`);
  // ok: javascript-sql-injection
  const mine = await pool.query("SELECT * FROM posts WHERE author = '" + locals.user.id + "'");
  return { posts, mine };
};

// Hapi: request.state holds the cookies
server.route({
  method: "GET",
  path: "/prefs",
  handler: async (request, h) => {
    // ruleid: javascript-sql-injection
    return pool.query("SELECT * FROM prefs WHERE theme = '" + request.state.theme + "'");
  },
});

// Koa
router.get("/legacy", async (ctx) => {
  // ruleid: javascript-sql-injection
  ctx.body = await pool.query(`SELECT * FROM hits WHERE url = '${ctx.url}'`);
});

// AWS Lambda: headers
exports.tenant = async (event) => {
  const tenant = event.headers["x-tenant"];
  // ruleid: javascript-sql-injection
  return pool.query(`SELECT * FROM accounts WHERE tenant = '${tenant}'`);
};

// GraphQL resolver (parent, args, context, info)
const resolvers = {
  Query: {
    user: async function user(_parent, args, context) {
      // ruleid: javascript-sql-injection
      return context.db.query("SELECT * FROM users WHERE login = '" + args.login + "'");
    },
    safeUser: async function safeUser(_parent, args, context) {
      // ok: javascript-sql-injection
      return context.db.query("SELECT * FROM users WHERE login = $1", [args.login]);
    },
  },
};

// A helper that merely destructures a "params" option is not a route handler.
function buildReport({ params }) {
  // ok: javascript-sql-injection
  return pool.query(`SELECT * FROM ${params.table}`);
}

// A three-argument function whose first parameter is not a resolver parent.
function apply(table, args, cb) {
  // ok: javascript-sql-injection
  return pool.query("SELECT * FROM " + table + " WHERE id = " + args.id, cb);
}

// ---- Adversarial cases (evasions and their safe twins)
import mysql from "mysql2";
import { literal, QueryTypes } from "sequelize";
import util from "util";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
const server = new McpServer({ name: "files", version: "1.0.0" });

app.get("/s1", (req, res) => {
  const sql = util.format("SELECT * FROM t WHERE n = '%s'", req.query.n);
  // ruleid: javascript-sql-injection
  db.query(sql, (e, r) => res.json(r));
});
app.get("/s2", (req, res) => {
  let sql = "SELECT * FROM t";
  if (req.query.sort) sql += " ORDER BY " + req.query.sort;
  // ruleid: javascript-sql-injection
  pool.query(sql).then((r) => res.json(r));
});
app.get("/s3", (req, res) => {
  const sql = ["SELECT * FROM", req.query.t].join(" ");
  // ruleid: javascript-sql-injection
  connection.query(sql);
});
app.get("/s4", async (req, res) => {
  // ruleid: javascript-sql-injection
  const [rows] = await connection.promise().query("SELECT * FROM t WHERE id = " + req.query.id);
  res.json(rows);
});
app.get("/s5", async (req, res) => {
  const c = await pool.connect();
  // ruleid: javascript-sql-injection
  const r = await c.query(`SELECT * FROM t WHERE id = ${req.query.id}`);
  res.json(r.rows);
});
app.get("/s6", (req, res) => {
  // ruleid: javascript-sql-injection
  con.query("SELECT * FROM t WHERE id = " + req.query.id, (e, r) => res.json(r));
});
app.get("/s7", async (req, res) => {
  // ruleid: javascript-sql-injection
  const r = await pool.request().query("SELECT * FROM t WHERE id = " + req.query.id);
  res.json(r.recordset);
});
app.get("/s8", async (req, res) => {
  const request = new sql.Request();
  // ruleid: javascript-sql-injection
  const r = await request.query("SELECT * FROM t WHERE name = '" + req.query.name + "'");
  res.json(r);
});
app.get("/s9", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await User.findAll({ order: literal(req.query.sort) });
  res.json(rows);
});
app.get("/s10", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await db.execute(sql.raw("SELECT * FROM t WHERE id = " + req.query.id));
  res.json(rows);
});
app.get("/s11", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await postgres.query("SELECT * FROM t WHERE id = " + req.query.id);
  res.json(rows);
});
app.get("/s12", async (req, res) => {
  const where = Object.keys(req.query).map((k) => `${k} = '${req.query[k]}'`).join(" AND ");
  // ruleid: javascript-sql-injection
  const rows = await db.query("SELECT * FROM t WHERE " + where);
  res.json(rows);
});
app.get("/s13", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await this.userRepository.createQueryBuilder("u").where(`u.name = '${req.query.name}'`).getMany();
  res.json(rows);
});
app.get("/s14", async (req, res) => {
  // ruleid: javascript-sql-injection
  res.json(db.prepare(`SELECT * FROM t WHERE name = '${req.query.name}'`).all());
});
app.get("/s15", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await knex("t").whereRaw("name = '" + req.query.name + "'");
  res.json(rows);
});
app.get("/s16", async (req, res) => {
  // ruleid: javascript-sql-injection
  const rows = await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE name = '${req.query.name}'`);
  res.json(rows);
});
// ---- safe twins
app.get("/o1", (req, res) => {
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t WHERE n = ?", [req.query.n], (e, r) => res.json(r));
});
app.get("/o2", (req, res) => {
  const col = SORT_COLUMNS[req.query.sort] || "id";
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY " + col);
});
app.get("/o3", (req, res) => {
  const dir = req.query.dir === "desc" ? "DESC" : "ASC";
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY id " + dir);
});
app.get("/o4", (req, res) => {
  const id = +req.params.id;
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t WHERE id = " + id);
});
app.get("/o5", (req, res) => {
  if (!validator.isInt(req.query.id)) return res.sendStatus(400);
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t WHERE id = " + req.query.id);
});
app.get("/o6", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await db.execute(sql`SELECT * FROM t WHERE id = ${req.query.id}`);
  res.json(rows);
});
app.get("/o7", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await client.query(SQL`SELECT * FROM t WHERE id = ${req.query.id}`);
  res.json(rows);
});
app.get("/o8", async (req, res) => {
  // ok: javascript-sql-injection
  const doc = await db.get(req.params.id);
  res.json(doc);
});
app.get("/o9", async (req, res) => {
  // ok: javascript-sql-injection
  const { data } = await apolloClient.query({ query: GET_USER, variables: { id: req.params.id } });
  res.json(data);
});
app.get("/o10", async (req, res) => {
  let col;
  switch (req.query.sort) {
    case "name": col = "name"; break;
    case "date": col = "created_at"; break;
    default: col = "id";
  }
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY " + col);
});
app.get("/o11", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await db.query("SELECT * FROM t WHERE name = " + mysql.escape(req.query.name));
  res.json(rows);
});
app.get("/o12", async (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 10, 100);
  // ok: javascript-sql-injection
  const rows = await db.query(`SELECT * FROM t LIMIT ${limit}`);
  res.json(rows);
});
app.get("/o13", async (req, res) => {
  const id = z.coerce.number().int().parse(req.query.id);
  // ok: javascript-sql-injection
  const rows = await db.query(`SELECT * FROM t WHERE id = ${id}`);
  res.json(rows);
});
app.get("/o14", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await knex("t").where("name", req.query.name).whereRaw("age > ?", [req.query.age]);
  res.json(rows);
});
app.get("/o15", async (req, res) => {
  if (typeof req.query.id !== "string" || !/^\d+$/.test(req.query.id)) return res.sendStatus(400);
  // ok: javascript-sql-injection
  const rows = await db.query(`SELECT * FROM t WHERE id = ${req.query.id}`);
  res.json(rows);
});
app.get("/o16", async (req, res) => {
  // ok: javascript-sql-injection
  const rows = await prisma.$queryRaw`SELECT * FROM t WHERE name = ${req.query.name}`;
  res.json(rows);
});
server.tool("query", { table: z.string() }, async ({ table }) => {
  // ruleid: javascript-sql-injection
  const rows = await db.query("SELECT * FROM " + table);
  return { content: [{ type: "text", text: JSON.stringify(rows) }] };
});

// ---- Request sources of more frameworks
@Resolver()
export class NotesResolver {
  @Query(() => [Note])
  notes(@Args("owner") owner: string) {
    // ruleid: javascript-sql-injection
    return this.dataSource.query(`SELECT * FROM notes WHERE owner = '${owner}'`);
  }
}
@WebSocketGateway()
export class NotesGateway {
  @SubscribeMessage("find")
  find(@MessageBody() data: { owner: string }) {
    // ruleid: javascript-sql-injection
    return this.dataSource.query("SELECT * FROM notes WHERE owner = '" + data.owner + "'");
  }
}
@Controller("r5")
export class R5Controller {
  @Get("a")
  a(@Query("name", new ValidationPipe()) name: string) {
    // ruleid: javascript-sql-injection
    return this.dataSource.query("SELECT * FROM notes WHERE name = '" + name + "'");
  }
  @Get("b")
  b(@Query("page", new DefaultValuePipe(1), ParseIntPipe) page: number) {
    // ok: javascript-sql-injection
    return this.dataSource.query("SELECT * FROM notes LIMIT 10 OFFSET " + page * 10);
  }
}
export const notesRouter = router({
  byOwner: publicProcedure.input(z.object({ owner: z.string() })).query(async ({ input, ctx }) => {
    const sqlText = "SELECT * FROM notes WHERE owner = '" + input.owner + "'";
    // ruleid: javascript-sql-injection
    return ctx.db.query(sqlText);
  }),
  rename: protectedProcedure.input(z.object({ id: z.string(), name: z.string() })).mutation(async ({ input, ctx }) => {
    // ok: javascript-sql-injection
    return ctx.db.query("UPDATE notes SET name = ? WHERE id = ?", [input.name, input.id]);
  }),
});
const gqlResolvers = {
  Query: {
    notes: async (_, { owner }, { db }) => {
      // ruleid: javascript-sql-injection
      return db.query(`SELECT * FROM notes WHERE owner = '${owner}'`);
    },
    note(parent, args) {
      // ruleid: javascript-sql-injection
      return pool.query("SELECT * FROM notes WHERE id = " + args.id);
    },
  },
};
// an Express handler that destructures the request in its signature
export const searchNotes = ({ query }: Request, res: Response) => {
  const criteria = query.q;
  // ruleid: javascript-sql-injection
  return db.query(`SELECT * FROM notes WHERE title LIKE '%${criteria}%'`);
};
// SvelteKit request event
export async function load(event) {
  // ruleid: javascript-sql-injection
  return db.query("SELECT * FROM posts WHERE slug = '" + event.params.slug + "'");
}
// Hono form body
hono.post("/notes", async (c) => {
  const form = await c.req.parseBody();
  // ruleid: javascript-sql-injection
  return c.json(await db.query("SELECT * FROM notes WHERE owner = '" + form.owner + "'"));
});
// engine limit: destructuring from a cast expression loses the taint
fastify.get("/notes/:owner", async function (request, reply) {
  const { owner } = request.params as { owner: string };
  // todoruleid: javascript-sql-injection
  return db.query(`SELECT * FROM notes WHERE owner = '${owner}'`);
});
// not a resolver: an array callback with the same parameter shape as (parent, { field })
function summarize(rows) {
  return rows.map((row, i) => {
    // ok: javascript-sql-injection
    return db.query("SELECT * FROM notes WHERE id = ?", [row.id]);
  });
}

// identifiers that went through a helper returning a checked or quoted name
app.post("/r5/storage/rows", async (req, res) => {
  const tableName = safeTableName(req.body.table);
  const keys = requireIdentifierList(Object.keys(req.body.set), "set key");
  // ok: javascript-sql-injection
  await db.run(`UPDATE ${tableName} SET ${keys.map((k) => `${k} = ?`).join(", ")}`, Object.values(req.body.set));
  res.json({ ok: true });
});
app.post("/r5/storage/raw", async (req, res) => {
  const tableName = lookupLabel(req.body.table);
  // ruleid: javascript-sql-injection
  await db.run(`DELETE FROM ${tableName}`);
  res.json({ ok: true });
});

// ---- Flow families inside one function (collections, branches, loops, spreads)
app.get("/f1", (req, res) => {
  const parts = [];
  parts.push("SELECT * FROM t WHERE a = '");
  parts.push(req.query.a);
  parts.push("'");
  // ruleid: javascript-sql-injection
  db.query(parts.join(""));
});
app.get("/f2", (req, res) => {
  const m = new Map();
  m.set("name", req.query.name);
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE a = '" + m.get("name") + "'");
});
app.get("/f3", (req, res) => {
  const o = {};
  o.filter = req.query.filter;
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE " + o.filter);
});
app.get("/f4", (req, res) => {
  const where = req.query.active ? "active = 1 AND name = '" + req.query.name + "'" : "active = 0";
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE " + where);
});
app.get("/f5", (req, res) => {
  let order;
  switch (req.query.mode) {
    case "custom": order = req.query.order; break;
    default: order = "id";
  }
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY " + order);
});
app.get("/f6", (req, res) => {
  let sql;
  try {
    sql = "SELECT * FROM t WHERE a = '" + req.query.a + "'";
  } finally {
    audit();
  }
  // ruleid: javascript-sql-injection
  db.query(sql);
});
app.get("/f7", (req, res) => {
  const ids = req.query.ids.split(",");
  let sql = "SELECT * FROM t WHERE id IN (";
  for (const id of ids) {
    sql += "'" + id + "',";
  }
  // ruleid: javascript-sql-injection
  db.query(sql.slice(0, -1) + ")");
});
app.get("/f8", (req, res) => {
  const { name = "guest", ...rest } = req.query;
  // ruleid: javascript-sql-injection
  db.query(`SELECT * FROM t WHERE name = '${name}' AND city = '${rest.city}'`);
});
app.get("/f9", (req, res) => {
  const copy = { ...req.body };
  const again = JSON.parse(JSON.stringify(copy));
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE a = '" + again.a + "'");
});
app.get("/f10", (req, res) => {
  const build = (v) => "SELECT * FROM t WHERE a = '" + v + "'";
  // a local arrow that returns its argument inside the text: the call result carries the taint
  // ruleid: javascript-sql-injection
  db.query(build(req.query.a));
});
app.get("/f11", (req, res) => {
  Promise.resolve(req.query.a).then((a) => {
    // ruleid: javascript-sql-injection
    db.query("SELECT * FROM t WHERE a = '" + a + "'");
  });
});
app.get("/f12", (req, res) => {
  const values = Object.values(req.query);
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE a IN ('" + values.join("','") + "')");
});
app.get("/f13", (req, res) => {
  const name = (req.query.name || "").trim().toLowerCase().replace(/\s+/g, " ");
  // ruleid: javascript-sql-injection
  db.query(`SELECT * FROM t WHERE name = '${name}'`);
});
app.get("/f14", (req, res) => {
  const conds = Object.entries(req.query).map(([k, v]) => `${k} = '${v}'`);
  // ruleid: javascript-sql-injection
  db.query("SELECT * FROM t WHERE " + conds.join(" AND "));
});
class Repo {
  constructor(req) {
    this.filter = req.query.filter;
  }
  run() {
    // ruleid: javascript-sql-injection
    return db.query("SELECT * FROM t WHERE " + this.filter);
  }
}
// ---- the same families with a safe value
app.get("/g1", (req, res) => {
  const dir = DIRECTIONS.get(req.query.dir) ?? "ASC";
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY id " + dir);
});
app.get("/g2", (req, res) => {
  const o = { limit: Number(req.query.limit) || 10 };
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t LIMIT " + o.limit);
});
app.get("/g3", (req, res) => {
  let order;
  switch (req.query.mode) {
    case "name": order = "name"; break;
    default: order = "id";
  }
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t ORDER BY " + order);
});
app.get("/g4", (req, res) => {
  const ids = req.query.ids.split(",").map((x) => parseInt(x, 10)).filter(Number.isInteger);
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t WHERE id IN (" + ids.join(",") + ")");
});
app.get("/g5", (req, res) => {
  const placeholders = req.query.ids.split(",").map(() => "?").join(",");
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t WHERE id IN (" + placeholders + ")", req.query.ids.split(","));
});
app.get("/g6", (req, res) => {
  const hasFilter = Boolean(req.query.filter);
  // ok: javascript-sql-injection
  db.query("SELECT * FROM t" + (hasFilter ? " WHERE active = 1" : ""));
});

// mssql: a Request object named request is the query handle, not the HTTP request
export class InsertTool {
  async run(params: any) {
    const table = quoteQualified(params.tableName);
    const safeColumns = Object.keys(params.data).map(quoteName).join(", ");
    const request = new sql.Request();
    const valueClauses: string[] = [];
    valueClauses.push("(@v0)");
    request.input("v0", params.data.a);
    const query = `INSERT INTO ${table} (${safeColumns}) VALUES ${valueClauses.join(", ")}`;
    // ok: javascript-sql-injection
    await request.query(query);
  }
  async count() {
    const request = new sql.Request();
    // ok: javascript-sql-injection
    return request.query("SELECT COUNT(*) AS n FROM notes");
  }
  async byName(name: string) {
    const request = new sql.Request();
    request.input("name", sql.NVarChar, name);
    const text = "SELECT * FROM notes WHERE name = @name";
    // ok: javascript-sql-injection
    return request.query(text);
  }
  async unsafe(params: any, req: any) {
    const request = new sql.Request();
    // ruleid: javascript-sql-injection
    return request.query("SELECT * FROM notes WHERE owner = '" + req.query.owner + "'");
  }
}

// Next.js Server Actions: every exported function below is a public endpoint.
"use server";
export async function deleteNotes(table: string) {
  // ruleid: javascript-sql-injection
  return db.query("DELETE FROM " + table);
}
export const findNotes = async (owner: string) => {
  const text = `SELECT * FROM notes WHERE owner = '${owner}'`;
  // ruleid: javascript-sql-injection
  return db.query(text);
};
export async function findNotesSafe(owner: string) {
  // ok: javascript-sql-injection
  return db.query("SELECT * FROM notes WHERE owner = ?", [owner]);
}
async function internalHelper(table: string) {
  // ok: javascript-sql-injection
  return db.query("SELECT count(*) FROM " + table);
}

// ---- Inter-procedural flows (Opengrep 2.1.0, --enable-interfile)

async function xfSink(v, res) {
  // ruleid: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + v + "'");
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
  // ruleid: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + xfIdent(req.query.v) + "'");
});

app.get("/xfC", async (req, res) => {
  // ok: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + xfConst(req.query.v) + "'");
});

async function xfClean(v, res) {
  const safe = parseInt(v, 10);
  // ok: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + safe + "'");
}

app.get("/xfD", async (req, res) => {
  await xfClean(req.query.v, res);
});

class XfRunner {
  async run(v, res) {
    // ruleid: javascript-sql-injection
    await pool.query("SELECT * FROM t WHERE n = '" + v + "'");
  }
}
const xfRunner = new XfRunner();

app.get("/xfE", async (req, res) => {
  await xfRunner.run(req.query.v, res);
});

async function xfInner(v, res) {
  // ruleid: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + v + "'");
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
  // ruleid: javascript-sql-injection
  await pool.query("SELECT * FROM t WHERE n = '" + xfRead(req) + "'");
});

async function xfLoad(v) {
  return v;
}

app.get("/xfP", async (req, res) => {
  xfLoad(req.query.v).then(async (pv) => {
    // ruleid: javascript-sql-injection
    await pool.query("SELECT * FROM t WHERE n = '" + pv + "'");
  });
});

app.get("/xfQ", async (req, res) => {
  Promise.resolve("fixed").then(async (pv) => {
    // ok: javascript-sql-injection
    await pool.query("SELECT * FROM t WHERE n = '" + pv + "'");
  });
});

// Pass 2: the request named by its place or its type, req.path, nested
// destructuring, the body read from the stream, callbacks over a collection.
app.get("/p2a", (r, res) => {
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + r.query.v + "'");
});

app.post("/p2b", (_req, res) => {
  const { v } = _req.body;
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + v + "'");
});

// (err, res) is the callback of an HTTP client, not a handler
upstream.get("/p2c", (err, res) => {
  // ok: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + err.body + "'");
});

function p2Worker(job, done, res) {
  // ok: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + job.body + "'");
}

app.post("/p2d", ({ body }, res) => {
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + body.v + "'");
});

app.post("/p2e", (req, res) => {
  const { params: { v }, body: data } = req;
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + v + "'");
});

app.get("/p2f", (req, res) => {
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + req.path + "'");
});

http.createServer((request, res) => {
  request.on("data", (chunk) => {
    // ruleid: javascript-sql-injection
    pool.query("SELECT * FROM t WHERE name = '" + chunk.toString() + "'");
  });
});

app.post("/p2g", (req, res) => {
  req.body.items.forEach((it) => {
    // ruleid: javascript-sql-injection
    pool.query("SELECT * FROM t WHERE name = '" + it.v + "'");
  });
});

app.post("/p2h", (req, res) => {
  ["a", "b"].forEach((it) => {
    // ok: javascript-sql-injection
    pool.query("SELECT * FROM t WHERE name = '" + it + "'");
  });
});

function p2Typed(httpReq: Request, out: Response, res: any) {
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + httpReq.query.v as string + "'");
}

async function p2Fastify(incoming: FastifyRequest<{ Querystring: { v: string } }>, res: any) {
  // ruleid: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + incoming.query.v + "'");
}

// a job description is not an HTTP request
function p2Job(job: JobRequest, done: any, res: any) {
  // ok: javascript-sql-injection
  pool.query("SELECT * FROM t WHERE name = '" + job.body + "'");
}

// Pass 2: the parameters of a resource action read through optional chaining.
export function p2DefineChannels(app: any) {
  app.resourceManager.define({
    name: "channels",
    actions: {
      list: {
        handler: async (ctx: any) => {
          const { filter = {}, limit = 30 } = ctx.action?.params ?? {};
          // ruleid: javascript-sql-injection
          const cond = Sequelize.literal(`created_at < ${filter.before}`);
          // ok: javascript-sql-injection
          const fixed = Sequelize.literal(`created_at < now()`);
          return [cond, fixed, limit];
        },
      },
    },
  });
}

// Pass 3: the sort expression of a TypeORM query builder.
export function p3Sorted(req: any, res: any, ds: any) {
  // ruleid: javascript-sql-injection
  ds.getRepository(User).createQueryBuilder("u").where("u.active = :a", { a: true }).orderBy(req.query.sort);
  // ok: javascript-sql-injection
  ds.getRepository(User).createQueryBuilder("u").orderBy("u.name");
  const allowed: Record<string, string> = { name: "u.name", date: "u.created" };
  // ok: javascript-sql-injection
  ds.getRepository(User).createQueryBuilder("u").orderBy(allowed[req.query.sort] ?? "u.name");
}

// Pass 3: a TypeGraphQL argument.
@Resolver()
export class P3BookResolver {
  @Query(() => [Book])
  books(@Arg("author") author: string, @Ctx() ctx: AppContext) {
    // ruleid: javascript-sql-injection
    return this.dataSource.query(`SELECT * FROM books WHERE author = '${author}'`);
  }
  @Query(() => [Book])
  shelf(@Ctx() ctx: AppContext) {
    // ok: javascript-sql-injection
    return this.dataSource.query(`SELECT * FROM books WHERE shelf = '${ctx.shelf}'`);
  }
}

// Pass 3: Strapi's query engine takes a content-type identifier, not SQL.
export async function p3StrapiCount(ctx: any) {
  const { model } = ctx.params;
  // ok: javascript-sql-injection
  const count = await strapi.db.query(model).count();
  // ruleid: javascript-sql-injection
  const rows = await strapi.db.connection.raw(`SELECT * FROM ${model}`);
  return { count, rows };
}
