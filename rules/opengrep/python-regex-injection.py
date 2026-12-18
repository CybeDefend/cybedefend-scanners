# Annotated test file for python-regex-injection. Deliberately vulnerable: do not run.
import re

import regex
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()
NAMES = ["alice", "bob"]


@app.route("/search")
def search():
    pattern = request.args["q"]
    # ruleid: python-regex-injection
    return str([n for n in NAMES if re.search(pattern, n)])


@app.route("/compile")
def compiled():
    # ruleid: python-regex-injection
    rx = re.compile("^" + request.args["prefix"])
    return str([n for n in NAMES if rx.match(n)])


def django_view(request):
    # ruleid: python-regex-injection
    return re.sub(request.POST["find"], "", "some text")


@api.get("/filter")
async def filter_names(expr: str):
    # ruleid: python-regex-injection
    return [n for n in NAMES if regex.match(expr, n)]


@app.route("/escaped")
def escaped():
    # ok: python-regex-injection
    rx = re.compile(re.escape(request.args["q"]))
    return str([n for n in NAMES if rx.search(n)])


@app.route("/subject")
def subject():
    # The request value is the text searched, not the pattern.
    # ok: python-regex-injection
    return str(re.match(r"^[a-z]+$", request.args["name"]) is not None)


@app.route("/split")
def split():
    # ok: python-regex-injection
    return str(re.split(r"[,;]", request.args["list"]))


def from_config(pattern):
    # ok: python-regex-injection
    return re.compile(pattern)


@app.route("/more-regex")
def more_regex():
    needle = request.args.get("needle", "")
    # ruleid: python-regex-injection
    first = re.sub(needle, "", "some text")
    # ruleid: python-regex-injection
    second = re.match("^" + needle + "$", "some text")
    # A plain substring replacement is not a regular expression.
    # ok: python-regex-injection
    third = "some text".replace(needle, "")
    # ok: python-regex-injection
    fourth = re.sub(re.escape(needle), "", "some text")
    cut = needle[:64]
    # ruleid: python-regex-injection
    fifth = re.findall(cut, "some text")
    return str([first, second, third, fourth, fifth])


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-regex-injection
    return re.search(value, "alice")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-regex-injection
    return re.search(value, "alice")


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "^a"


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
    _xf_sink_fixed_callers("^a")
    # The helper returns its argument.
    # ruleid: python-regex-injection
    re.search(_xf_same(v), "alice")
    # The helper returns a fixed value.
    # ok: python-regex-injection
    re.search(_xf_fixed(v), "alice")
    # The helper converts the value to a number.
    # ok: python-regex-injection
    re.search(_xf_number(v), "alice")
    # The helper refuses a value outside a fixed list.
    # ok: python-regex-injection
    re.search(_xf_allowed(v), "alice")
    return "done"
