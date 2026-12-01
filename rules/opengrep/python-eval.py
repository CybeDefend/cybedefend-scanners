# Annotated test file for python-eval. Deliberately vulnerable: do not run.
import ast
import builtins
import json
from enum import Enum
from unittest import mock

from django.http import JsonResponse
from fastapi import Depends, FastAPI, Query
from flask import Flask, request
from flask import request as flask_request

app = Flask(__name__)
api = FastAPI()


@app.route("/calc")
def calc():
    # ruleid: python-eval
    return str(eval(request.args["q"]))


@app.route("/calc2")
def calc_local():
    expr = request.form.get("expr", "0")
    # ruleid: python-eval
    result = eval(expr, {"__builtins__": {}})
    return str(result)


@app.post("/calc3")
def calc_built():
    body = flask_request.get_json()
    # ruleid: python-eval
    return str(builtins.eval("1 + " + body["n"]))


@app.route("/calc/<expr>")
def calc_path(expr):
    # ruleid: python-eval
    return str(eval(f"({expr}) * 2"))


def django_view(request):
    # ruleid: python-eval
    value = eval(request.GET.get("v"))
    return JsonResponse({"v": value})


@api.get("/fastapi")
async def fastapi_calc(q: str = Query(...)):
    # ruleid: python-eval
    return {"r": eval(q)}


@api.get("/fastapi2")
async def fastapi_calc2(q: str | None = None):
    # ruleid: python-eval
    return {"r": eval(q.strip())}


@app.route("/safe-literal")
def safe_literal():
    # ok: python-eval
    return str(ast.literal_eval(request.args["q"]))


@app.route("/safe-json")
def safe_json():
    # ok: python-eval
    return str(json.loads(request.args["q"]))


@app.route("/safe-int")
def safe_int():
    n = int(request.args["n"])
    # ok: python-eval
    return str(eval(f"{n} * 2"))


@app.route("/constant")
def constant():
    # ok: python-eval
    return str(eval("1 + 1"))


def get_db():
    return None


@api.get("/deps")
async def with_dep(db=Depends(get_db), limit: int = 10):
    # ok: python-eval
    eval(db)
    # ok: python-eval
    return {"r": eval(f"{limit} + 1")}


def helper(expr):
    # A plain function parameter is not a request input.
    # ok: python-eval
    return eval(expr)


def from_config(settings):
    # ok: python-eval
    return eval(settings.FORMULA)


def cross_function():
    expr = request.args["q"]
    # Interprocedural flow is out of reach of this rule.
    # todoruleid: python-eval
    return helper(expr)


@api.get("/mode")
async def enum_param(mode: Mode = Mode.fast):
    # An Enum parameter only takes the declared values.
    # ok: python-eval
    return {"r": eval(mode.value)}


@mock.patch("app.service.call")
def test_eval(mocked, expr):
    # A test decorated with mock.patch is not a route.
    # ok: python-eval
    eval(expr)


class Mode(str, Enum):
    fast = "1"
