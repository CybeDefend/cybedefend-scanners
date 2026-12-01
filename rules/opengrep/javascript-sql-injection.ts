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
