# Annotated test file for python-llm-output-sql-injection. Deliberately vulnerable: do not run.
import json
import sqlite3

import anthropic
import pandas as pd
import sqlalchemy
from langchain_openai import ChatOpenAI
from openai import OpenAI
from sqlalchemy import text

client = OpenAI()
claude = anthropic.Anthropic()
llm = ChatOpenAI(model="gpt-4o")


def text_to_sql(question, conn: sqlite3.Connection):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    sql = resp.choices[0].message.content.strip().strip("`")
    cur = conn.cursor()
    # ruleid: python-llm-output-sql-injection
    cur.execute(sql)
    return cur.fetchall()


def claude_sql(question, engine):
    msg = claude.messages.create(model="claude-sonnet-4-5", max_tokens=512, messages=[{"role": "user", "content": question}])
    with engine.connect() as conn:
        # ruleid: python-llm-output-sql-injection
        return conn.execute(text(msg.content[0].text)).fetchall()


def chain_filter(question, conn):
    where = llm.invoke(f"Write a SQL WHERE clause for: {question}").content
    # ruleid: python-llm-output-sql-injection
    return pd.read_sql("SELECT * FROM orders WHERE " + where, conn)


async def asyncpg_query(pool, question, aclient):
    resp = await aclient.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    async with pool.acquire() as conn:
        # ruleid: python-llm-output-sql-injection
        return await conn.fetch(resp.choices[0].message.content)


def bound_parameter(question, conn):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    label = resp.choices[0].message.content
    # The model output is a bound value, not SQL text.
    # ok: python-llm-output-sql-injection
    conn.execute("INSERT INTO labels (question, label) VALUES (?, ?)", (question, label))


def bound_sqlalchemy(question, engine):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    with engine.connect() as conn:
        # ok: python-llm-output-sql-injection
        conn.execute(text("UPDATE tickets SET summary = :s WHERE id = 1"), {"s": resp.choices[0].message.content})


def numeric(question, conn):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}])
    limit = int(resp.choices[0].message.content)
    # ok: python-llm-output-sql-injection
    conn.execute(f"SELECT * FROM items LIMIT {limit}")


def plain_sql(conn, user_query):
    # Not model output.
    # ok: python-llm-output-sql-injection
    conn.execute("SELECT 1")


def anthropic_tool_sql(question, conn):
    msg = claude.messages.create(model="claude-sonnet-4-5", max_tokens=512, tools=[], messages=[{"role": "user", "content": question}])
    for block in msg.content:
        if block.type == "tool_use":
            # ruleid: python-llm-output-sql-injection
            conn.execute(block.input["sql"])


def openai_tool_sql(question, conn):
    resp = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}], tools=[])
    args = json.loads(resp.choices[0].message.tool_calls[0].function.arguments)
    # ruleid: python-llm-output-sql-injection
    conn.execute(f"SELECT * FROM orders WHERE status = '{args['status']}'")
    # ok: python-llm-output-sql-injection
    conn.execute("SELECT * FROM orders WHERE status = ?", (args["status"],))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    cur = sqlite3.connect("app.db").cursor()
    # ruleid: python-llm-output-sql-injection
    return cur.execute(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    cur = sqlite3.connect("app.db").cursor()
    # ok: python-llm-output-sql-injection
    return cur.execute(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "SELECT 1"


def _xf_number(value):
    return str(int(value))


def xf_caller(question, conn: sqlite3.Connection):
    v = client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": question}]).choices[0].message.content
    cur = sqlite3.connect("app.db").cursor()
    _xf_sink(v)
    _xf_sink_fixed_callers("SELECT 1")
    # The helper returns its argument.
    # ruleid: python-llm-output-sql-injection
    cur.execute(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-llm-output-sql-injection
    cur.execute(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-llm-output-sql-injection
    cur.execute(_xf_number(v))
    return "done"
