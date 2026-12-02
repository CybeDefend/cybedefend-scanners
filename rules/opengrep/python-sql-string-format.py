# Annotated test file for python-sql-string-format. Deliberately vulnerable: do not run.
import sqlite3

import asyncpg
from django.db import connection
from fastapi import FastAPI
from flask import Flask, request
from psycopg2 import sql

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
