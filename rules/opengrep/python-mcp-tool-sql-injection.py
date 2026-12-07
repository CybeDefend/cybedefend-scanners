# Annotated test file for python-mcp-tool-sql-injection. Deliberately vulnerable: do not run.
import sqlite3

import pandas as pd
import sqlalchemy
from fastmcp import FastMCP
from mcp.server import Server
from sqlalchemy import text

mcp = FastMCP("db")
server = Server("db")
conn = sqlite3.connect("app.db")
engine = sqlalchemy.create_engine("postgresql://app@db/app")
TABLES = {"users", "orders"}


@mcp.tool()
def read_query(query: str) -> list:
    cur = conn.cursor()
    # ruleid: python-mcp-tool-sql-injection
    cur.execute(query)
    return cur.fetchall()


@mcp.tool()
def find_user(email: str) -> list:
    # ruleid: python-mcp-tool-sql-injection
    return conn.execute(f"SELECT * FROM users WHERE email = '{email}'").fetchall()


@mcp.tool
async def orders(status: str) -> list:
    with engine.connect() as c:
        # ruleid: python-mcp-tool-sql-injection
        return c.execute(text("SELECT * FROM orders WHERE status = '" + status + "'")).fetchall()


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    table = arguments["table"]
    # ruleid: python-mcp-tool-sql-injection
    return pd.read_sql("SELECT * FROM {}".format(table), engine)


@mcp.tool()
async def pg_count(pool, table_name: str) -> int:
    async with pool.acquire() as conn:
        # ruleid: python-mcp-tool-sql-injection
        return await conn.fetchval(f"SELECT count(*) FROM {table_name}")


@mcp.tool()
def find_user_bound(email: str) -> list:
    # ok: python-mcp-tool-sql-injection
    return conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchall()


@mcp.tool()
def orders_bound(status: str) -> list:
    with engine.connect() as c:
        # ok: python-mcp-tool-sql-injection
        return c.execute(text("SELECT * FROM orders WHERE status = :s"), {"s": status}).fetchall()


@mcp.tool()
def count_rows(table: str) -> int:
    if table not in TABLES:
        raise ValueError("unknown table")
    # ok: python-mcp-tool-sql-injection
    return conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]


@mcp.tool()
def recent(limit: int = 10) -> list:
    # ok: python-mcp-tool-sql-injection
    return conn.execute(f"SELECT * FROM events ORDER BY ts DESC LIMIT {limit}").fetchall()


@mcp.tool()
def recent_str(limit: str) -> list:
    n = int(limit)
    # ok: python-mcp-tool-sql-injection
    return conn.execute("SELECT * FROM events LIMIT %d" % n).fetchall()


def not_a_tool(query):
    # ok: python-mcp-tool-sql-injection
    return conn.execute(query).fetchall()


@mcp.tool()
def run_command(command: str) -> str:
    # A command runner, not a database: reported by the command rules if its
    # implementation reaches a shell.
    # ok: python-mcp-tool-sql-injection
    return executor.execute(command)


@app.read_resource()
async def read_resource(uri: AnyUrl) -> str:
    """The table name is cut out of the resource URI."""
    uri_text = str(uri)
    table = uri_text[8:].split("/")[0]
    cursor = connection.cursor()
    # ruleid: python-mcp-tool-sql-injection
    cursor.execute(f"SELECT * FROM {table} LIMIT 100")
    checked = validate_identifier(table)
    return str(cursor.fetchall())


@app.read_resource()
async def read_resource_checked(uri: AnyUrl) -> str:
    """Only a known table name reaches the statement."""
    table = str(uri).split("/")[-1]
    if table not in KNOWN_TABLES:
        raise ValueError("unknown table")
    cursor = connection.cursor()
    # ok: python-mcp-tool-sql-injection
    cursor.execute(f"SELECT * FROM {table} LIMIT 100")
    return str(cursor.fetchall())
