# Annotated test file for python-sql-string-format. Deliberately vulnerable: do not run.
import sqlite3

import asyncpg
import pandas
from django.db import connection
from fastapi import FastAPI
from flask import Flask, request
from psycopg2 import sql
from sqlalchemy import delete, select

app = Flask(__name__)
api = FastAPI()
conn = sqlite3.connect("app.db")


@app.route("/user")
def by_name():
    name = request.args["name"]
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return str(cursor.fetchall())


@app.route("/user/<user_id>")
def by_id(user_id):
    cur = conn.cursor()
    # ruleid: python-sql-string-format
    cur.execute(f"SELECT * FROM users WHERE id = {user_id}")
    return str(cur.fetchone())


@app.route("/email")
def by_email():
    query = "SELECT * FROM users WHERE email = '{}'".format(request.args.get("email"))
    # ruleid: python-sql-string-format
    conn.execute(query)
    return "ok"


def django_view(request):
    role = request.GET["role"]
    with connection.cursor() as cursor:
        # ruleid: python-sql-string-format
        cursor.execute("SELECT * FROM auth_user WHERE role = '" + role + "'")


def django_view_direct(request):
    # ruleid: python-sql-string-format
    connection.cursor().execute("DELETE FROM t WHERE k = '%s'" % request.POST["k"])


@api.get("/orders")
async def orders(status: str):
    db = await asyncpg.connect("postgresql://localhost/app")
    # ruleid: python-sql-string-format
    return await db.fetch(f"SELECT * FROM orders WHERE status = '{status}'")


@app.route("/sort")
def sort_by():
    column = request.args["sort"]
    stmt = "SELECT id, name FROM users ORDER BY " + column
    # ruleid: python-sql-string-format
    conn.executescript(stmt)
    return "ok"


@app.route("/bound")
def by_name_bound():
    cursor = conn.cursor()
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = ?", (request.args["name"],))
    return "ok"


@app.route("/count")
def count():
    cursor = conn.cursor()
    # ok: python-sql-string-format
    cursor.execute("SELECT count(*) FROM users")
    return "ok"


@app.route("/limit")
def limit():
    n = int(request.args["n"])
    cursor = conn.cursor()
    # ok: python-sql-string-format
    cursor.execute(f"SELECT * FROM users LIMIT {n}")
    return "ok"


@app.route("/table")
def table():
    query = sql.SQL("SELECT * FROM {} WHERE id = %s").format(sql.Identifier(request.args["t"]))
    cursor = conn.cursor()
    # ok: python-sql-string-format
    cursor.execute(query, (1,))
    return "ok"


@api.post("/graphql")
async def graphql_endpoint(body: dict):
    # A GraphQL schema is not a database cursor.
    # ok: python-sql-string-format
    return await schema.execute(body["query"])


@app.route("/cache")
def cache_lookup():
    # ok: python-sql-string-format
    return str(cache.fetch(f"user:{request.args['id']}"))


def report(cursor, table):
    # Values from the calling code, not from a request.
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM %s" % table)


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
class OrdersHandler(RequestHandler):
    def get(self):
        cur = conn.cursor()
        # ruleid: python-sql-string-format
        cur.execute("SELECT * FROM orders WHERE id = '%s'" % self.get_query_argument("id"))


def pyramid_orders(request):
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM orders WHERE owner = '" + request.params["owner"] + "'")
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM orders WHERE owner = ?", (request.params["owner"],))


async def aio_orders(request):
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    cursor.execute(f"SELECT * FROM orders WHERE tag = '{request.query['tag']}'")


class OrderResource:
    def on_get(self, req, resp, order_id):
        cur = conn.cursor()
        # Falcon path parameters are not sources: anchoring on every responder signature costs too much scan time.
        # todoruleid: python-sql-string-format
        cur.execute(f"SELECT * FROM orders WHERE id = {order_id}")
        # ruleid: python-sql-string-format
        cur.execute("SELECT * FROM orders WHERE tag = '%s'" % req.get_param("tag"))


def handler(event, context):
    cur = conn.cursor()
    # ruleid: python-sql-string-format
    cur.execute("DELETE FROM sessions WHERE id = '%s'" % event["pathParameters"]["id"])
    # ok: python-sql-string-format
    cur.execute("DELETE FROM sessions WHERE id = ?", (event["pathParameters"]["id"],))


@app.route("/customers", methods=["POST"])
def customers():
    content = request.json
    term = content["search"]
    statement = "SELECT first_name, last_name FROM customer WHERE username = '%s';" % term
    # ruleid: python-sql-string-format
    rows = db.engine.execute(statement)
    # ok: python-sql-string-format
    safe_rows = db.engine.execute("SELECT first_name FROM customer WHERE username = :u", {"u": term})
    return str(list(rows) + list(safe_rows))


@app.route("/frames")
def frames():
    table_filter = request.args.get("region", "")
    # ruleid: python-sql-string-format
    frame = pandas.read_sql("SELECT * FROM sales WHERE region = '" + table_filter + "'", conn)
    # ok: python-sql-string-format
    bound = pandas.read_sql("SELECT * FROM sales WHERE region = ?", conn, params=[table_filter])
    return frame.to_json() + bound.to_json()


@app.route("/numbered-handles")
def numbered_handles():
    name = request.args.get("name", "")
    query = "SELECT * FROM users WHERE name = '{}'".format(name)
    # ruleid: python-sql-string-format
    cnx.execute(query)
    # ruleid: python-sql-string-format
    conn2.execute(query)
    # A command runner that happens to have an execute method.
    # ok: python-sql-string-format
    task_runner.execute(query)
    return "ok"


@app.route("/built-clauses")
def built_clauses():
    clauses = ["1 = 1"]
    if request.args.get("status"):
        clauses.append("status = '%s'" % request.args["status"])
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM orders WHERE " + " AND ".join(clauses))
    safe_clauses = ["1 = 1"]
    values = []
    if request.args.get("status"):
        safe_clauses.append("status = ?")
        values.append(request.args["status"])
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM orders WHERE " + " AND ".join(safe_clauses), values)
    return str(cursor.fetchall())


@app.route("/builder")
def builder():
    workspace = request.headers.get("X-Workspace-Id")
    # ok: python-sql-string-format
    row = db.session.execute(
        select(Tenant, Member).where(Tenant.id == workspace, Member.role == "owner")
    ).one_or_none()
    keys = request.json["keys"]
    statement = CacheKey.__table__.delete().where(CacheKey.cache_key.in_(keys))
    # ok: python-sql-string-format
    db.session.execute(statement)
    # ok: python-sql-string-format
    db.session.execute(delete(CacheKey).where(CacheKey.cache_key == keys[0]))
    return str(row)


@api.websocket("/ws/search")
async def ws_search(websocket):
    await websocket.accept()
    term = await websocket.receive_text()
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM items WHERE name LIKE '%" + term + "%'")
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM items WHERE name LIKE ?", ("%" + term + "%",))
    await websocket.send_text(str(cursor.fetchall()))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    cursor = conn.cursor()
    # ruleid: python-sql-string-format
    return cursor.execute("SELECT * FROM users WHERE name = '%s'" % value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    cursor = conn.cursor()
    # ok: python-sql-string-format
    return cursor.execute("SELECT * FROM users WHERE name = '%s'" % value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "fixed"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@app.route("/xf")
def xf_caller():
    v = request.args["v"]
    cursor = conn.cursor()
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % _xf_same(v))
    # The helper returns a fixed value.
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % _xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % _xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-sql-string-format
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % _xf_allowed(v))
    return "done"


# --- Prisma Client Python: raw queries ---


@api.get("/global/spend/logs")
async def prisma_raw(api_key: str):
    sql_query = "SELECT * FROM spend WHERE api_key = '" + api_key + "'"
    # ruleid: python-sql-string-format
    return await prisma_client.db.query_raw(sql_query)


@api.get("/global/spend/logs-bound")
async def prisma_raw_bound(api_key: str):
    # ok: python-sql-string-format
    return await prisma_client.db.query_raw("SELECT * FROM spend WHERE api_key = $1", api_key)


@api.get("/global/spend/logs-keyword")
async def prisma_raw_keyword(api_key: str):
    sql_query = """SELECT * FROM spend WHERE api_key = '""" + api_key + """'"""
    # ruleid: python-sql-string-format
    first = await prisma_client.db.query_raw(query=sql_query)
    # ok: python-sql-string-format
    second = await prisma_client.db.query_raw(query="SELECT * FROM spend WHERE api_key = $1", values=[api_key])
    return first, second


# --- Raw SQL entry points of other libraries (pass 3 inventory) ---

import duckdb


@app.route("/other-sql")
def other_sql():
    name = request.args["name"]
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    # ruleid: python-sql-string-format
    peewee_db.execute_sql(query)
    # ruleid: python-sql-string-format
    duckdb.sql(query)
    # ruleid: python-sql-string-format
    lite = sqlite_utils_db.query(f"SELECT * FROM users WHERE name = '{name}'")
    # ruleid: python-sql-string-format
    click = clickhouse.command(f"ALTER TABLE users DELETE WHERE name = '{name}'")
    # ok: python-sql-string-format
    peewee_db.execute_sql("SELECT * FROM users WHERE name = ?", (name,))
    # ok: python-sql-string-format
    rows = orm_session.query(name)
    return str(lite) + str(click) + str(rows)


@api.get("/other-sql-async")
async def other_sql_async(name: str):
    query = "SELECT * FROM users WHERE name = '" + name + "'"
    # ruleid: python-sql-string-format
    rows = await database.fetch_all(query)
    # ruleid: python-sql-string-format
    one = await tortoise_conn.execute_query(query)
    # ok: python-sql-string-format
    bound = await database.fetch_all("SELECT * FROM users WHERE name = :name", {"name": name})
    return str(rows) + str(one) + str(bound)
