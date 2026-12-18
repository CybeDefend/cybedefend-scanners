# Annotated test file for python-eval. Deliberately vulnerable: do not run.
import pandas
import streamlit
import numexpr
import sympy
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
    # Reached from cross_function() below with a request value: the finding
    # is reported here, on the sink.
    # ruleid: python-eval
    return eval(expr)


def helper_never_called_with_request_data(expr):
    # A plain function parameter is not a request input.
    # ok: python-eval
    return eval(expr)


def from_config(settings):
    # ok: python-eval
    return eval(settings.FORMULA)


def cross_function():
    expr = request.args["q"]
    # The call itself is not a finding; the sink inside helper() is.
    # ok: python-eval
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


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
def lambda_calc(event, context):
    # ruleid: python-eval
    return eval(event["queryStringParameters"]["expr"])


class CalcHandler(RequestHandler):
    def get(self):
        # ruleid: python-eval
        return eval(self.get_argument("expr"))

    def post(self):
        # ok: python-eval
        return ast.literal_eval(self.get_body_argument("value"))


async def aio_calc(request):
    data = await request.json()
    # ruleid: python-eval
    return eval(data["expr"])


@app.route("/math")
def math_helpers():
    expr = request.args.get("expr", "")
    # ruleid: python-eval
    first = sympy.sympify(expr)
    # ruleid: python-eval
    second = numexpr.evaluate(expr)
    # ruleid: python-eval
    third = pandas.eval("total * " + expr)
    # ok: python-eval
    fixed = numexpr.evaluate("a + b", local_dict={"a": 1, "b": 2})
    # ok: python-eval
    literal = ast.literal_eval(expr)
    # A number parsed from the request cannot carry code.
    # ok: python-eval
    scaled = eval("2 ** %d" % int(expr))
    return str([first, second, third, fixed, literal, scaled])


@app.route("/math-sliced")
def math_sliced():
    raw = request.args.get("expr", "")
    body = raw[1:-1]
    # ruleid: python-eval
    return str(eval(body))


@app.route("/math-collected")
def math_collected():
    terms = []
    for key in ("a", "b"):
        terms.append(request.args.get(key, "0"))
    # ruleid: python-eval
    return str(eval(" + ".join(terms)))


@app.route("/restricted-globals")
def restricted_globals():
    # Empty builtins do not make eval safe (object subclasses stay reachable).
    # ruleid: python-eval
    return str(eval(request.args["expr"], {"__builtins__": {}}, {}))


class Evaluator:
    def eval(self, text):
        return text


@app.route("/own-eval")
def own_eval():
    # A method named eval on an application object.
    # ok: python-eval
    return Evaluator().eval(request.args["expr"])


def streamlit_page():
    formula = streamlit.text_input("Formula")
    # ruleid: python-eval
    streamlit.write(eval(formula))
    amount = streamlit.number_input("Amount")
    # A number widget returns a number.
    # ok: python-eval
    streamlit.write(eval("2 * %f" % amount))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-eval
    return eval(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-eval
    return eval(value)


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
    # ruleid: python-eval
    eval(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-eval
    eval(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-eval
    eval(_xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-eval
    eval(_xf_allowed(v))
    return "done"


# --- js2py runs the string as JavaScript that can import Python modules ---


@app.route("/cnl/addcrypted2", methods=["POST"])
def js2py_eval():
    import js2py

    jk = request.form["jk"]
    # ruleid: python-eval
    return js2py.eval_js(f"{jk} f()")


@app.route("/cnl/fixed-script")
def js2py_fixed_script():
    import js2py

    # ok: python-eval
    return js2py.eval_js("function f() { return 1 } f()")
