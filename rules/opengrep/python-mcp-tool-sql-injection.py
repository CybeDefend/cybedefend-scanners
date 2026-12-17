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


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    cur = conn.cursor()
    # ruleid: python-mcp-tool-sql-injection
    return cur.execute(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    cur = conn.cursor()
    # ok: python-mcp-tool-sql-injection
    return cur.execute(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "SELECT 1"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@mcp.tool()
def xf_caller(v: str) -> str:
    cur = conn.cursor()
    _xf_sink(v)
    _xf_sink_fixed_callers("SELECT 1")
    # The helper returns its argument.
    # ruleid: python-mcp-tool-sql-injection
    cur.execute(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-mcp-tool-sql-injection
    cur.execute(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-mcp-tool-sql-injection
    cur.execute(_xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-mcp-tool-sql-injection
    cur.execute(_xf_allowed(v))
    return "done"


# --- Tools written as a class: the model fills in the arguments of _run / forward ---

from langchain_core.tools import BaseTool


class LookupTool(BaseTool):
    def _run(self, name: str) -> list:
        conn = sqlite3.connect("app.db")
        # ruleid: python-mcp-tool-sql-injection
        return conn.execute("SELECT * FROM users WHERE name = '" + name + "'").fetchall()


class LookupBoundTool(BaseTool):
    def _run(self, name: str) -> list:
        conn = sqlite3.connect("app.db")
        # ok: python-mcp-tool-sql-injection
        return conn.execute("SELECT * FROM users WHERE name = ?", (name,)).fetchall()
