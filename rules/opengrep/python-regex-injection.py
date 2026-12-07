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
