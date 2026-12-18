# Annotated test file for python-format-string-injection. Deliberately vulnerable: do not run.
from string import Template

from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()
CONFIG = {"secret": "s3cr3t"}


class User:
    def __init__(self, name):
        self.name = name


@app.route("/greeting")
def greeting():
    template = request.args.get("template", "Hello {user.name}")
    # ruleid: python-format-string-injection
    return template.format(user=User("alice"))


@app.route("/message")
def message():
    # ruleid: python-format-string-injection
    return request.form["msg"].format_map({"user": User("bob"), "config": CONFIG})


def django_view(request):
    fmt = request.GET["fmt"].strip()
    # ruleid: python-format-string-injection
    return fmt.format(request.user)


@api.get("/label")
async def label(pattern: str):
    # ruleid: python-format-string-injection
    return {"label": pattern.format(app=api)}


@app.route("/safe")
def safe():
    # ok: python-format-string-injection
    return "Hello {}".format(request.args["name"])


@app.route("/fstring")
def fstring():
    # ok: python-format-string-injection
    return f"Hello {request.args['name']}"


@app.route("/template")
def template():
    # ok: python-format-string-injection
    return Template(request.args["tpl"]).safe_substitute(name="alice")


def render(fmt, **values):
    # ok: python-format-string-injection
    return fmt.format(**values)


@app.route("/more-format")
def more_format():
    layout = request.args.get("layout", "")
    # The request value is an argument of a fixed format string.
    # ok: python-format-string-injection
    first = "{0} items".format(layout)
    # ok: python-format-string-injection
    second = "Hello %s" % layout
    return first + second


@app.route("/pretty-sql")
def pretty_sql():
    statement = request.args.get("sql", "")
    # A formatter object whose format() takes no argument.
    # ok: python-format-string-injection
    return SqlScript(statement).format()


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-format-string-injection
    return value.format(user=User("alice"))


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-format-string-injection
    return value.format(user=User("alice"))


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "Hello {user.name}"


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@app.route("/xf")
def xf_caller():
    v = request.args["v"]
    _xf_sink(v)
    _xf_sink_fixed_callers("Hello {user.name}")
    # The helper returns its argument.
    # ruleid: python-format-string-injection
    _xf_same(v).format(user=User("alice"))
    # The helper returns a fixed value.
    # ok: python-format-string-injection
    _xf_fixed(v).format(user=User("alice"))
    # The helper refuses a value outside a fixed list.
    # ok: python-format-string-injection
    _xf_allowed(v).format(user=User("alice"))
    return "done"
