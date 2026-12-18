# Annotated test file for python-sqlalchemy-text-injection. Deliberately vulnerable: do not run.
import sqlalchemy as sa
from fastapi import Depends, FastAPI
from flask import Flask, request
from sqlalchemy import bindparam, literal_column, select, text
from sqlalchemy.orm import Session

app = Flask(__name__)
api = FastAPI()
engine = sa.create_engine("sqlite://")


@app.route("/users")
def users():
    name = request.args["name"]
    with engine.connect() as conn:
        # ruleid: python-sqlalchemy-text-injection
        rows = conn.execute(text(f"SELECT * FROM users WHERE name = '{name}'"))
        return str(rows.all())


@app.route("/users2")
def users_alias():
    stmt = "SELECT * FROM users WHERE role = '%s'" % request.args.get("role")
    with engine.connect() as conn:
        # ruleid: python-sqlalchemy-text-injection
        return str(conn.execute(sa.text(stmt)).all())


@app.route("/sorted")
def sorted_users():
    # ruleid: python-sqlalchemy-text-injection
    query = select(literal_column("id")).order_by(literal_column(request.args["sort"]))
    return str(query)


@app.route("/driver")
def driver_sql():
    with engine.connect() as conn:
        # ruleid: python-sqlalchemy-text-injection
        conn.exec_driver_sql("DELETE FROM jobs WHERE id = " + request.form["id"])
    return "ok"


def get_session():
    return Session(engine)


@api.get("/items")
def items(q: str, db: Session = Depends(get_session)):
    # ruleid: python-sqlalchemy-text-injection
    return db.execute(text("SELECT * FROM items WHERE title LIKE '%" + q + "%'")).all()


@app.route("/bound")
def bound():
    with engine.connect() as conn:
        # ok: python-sqlalchemy-text-injection
        rows = conn.execute(text("SELECT * FROM users WHERE name = :name"), {"name": request.args["name"]})
        return str(rows.all())


@app.route("/bindparams")
def bindparams():
    # ok: python-sqlalchemy-text-injection
    stmt = text("SELECT * FROM users WHERE name = :n").bindparams(bindparam("n", request.args["name"]))
    return str(stmt)


@api.get("/limit")
def limited(limit: int, db: Session = Depends(get_session)):
    # A FastAPI parameter typed int is validated before the handler runs.
    # ok: python-sqlalchemy-text-injection
    return db.execute(text(f"SELECT * FROM items LIMIT {limit}")).all()


@api.get("/dep")
def from_dependency(db: Session = Depends(get_session)):
    # ok: python-sqlalchemy-text-injection
    return db.execute(text(f"SELECT * FROM {db.bind.url.database}")).all()


def migration(conn, table):
    # ok: python-sqlalchemy-text-injection
    conn.execute(text(f"ANALYZE {table}"))


@app.route("/more-text")
def more_text():
    column = request.args.get("sort", "id")
    # ruleid: python-sqlalchemy-text-injection
    ordered = db.session.query(User).order_by(text(column)).all()
    # ok: python-sqlalchemy-text-injection
    bound = db.session.execute(text("SELECT * FROM users WHERE name = :name"), {"name": column}).all()
    if column not in ("id", "name", "created_at"):
        column = "id"
    # ok: python-sqlalchemy-text-injection
    checked = db.session.execute(text("SELECT * FROM users ORDER BY " + column)).all()
    return str(len(ordered) + len(bound) + len(checked))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-sqlalchemy-text-injection
    return engine.connect().execute(text("SELECT * FROM users WHERE name = '" + value + "'"))


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-sqlalchemy-text-injection
    return engine.connect().execute(text("SELECT * FROM users WHERE name = '" + value + "'"))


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
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-sqlalchemy-text-injection
    engine.connect().execute(text("SELECT * FROM users WHERE name = '" + _xf_same(v) + "'"))
    # The helper returns a fixed value.
    # ok: python-sqlalchemy-text-injection
    engine.connect().execute(text("SELECT * FROM users WHERE name = '" + _xf_fixed(v) + "'"))
    # The helper converts the value to a number.
    # ok: python-sqlalchemy-text-injection
    engine.connect().execute(text("SELECT * FROM users WHERE name = '" + _xf_number(v) + "'"))
    # The helper refuses a value outside a fixed list.
    # ok: python-sqlalchemy-text-injection
    engine.connect().execute(text("SELECT * FROM users WHERE name = '" + _xf_allowed(v) + "'"))
    return "done"
