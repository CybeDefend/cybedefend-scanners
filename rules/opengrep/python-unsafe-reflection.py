# Annotated test file for python-unsafe-reflection. Deliberately vulnerable: do not run.
import importlib
import pydoc

from fastapi import FastAPI
from flask import Flask, request

from . import exporters

app = Flask(__name__)
api = FastAPI()
EXPORTERS = {"csv": exporters.csv_export, "json": exporters.json_export}


@app.route("/export")
def export():
    fmt = request.args["format"]
    # ruleid: python-unsafe-reflection
    module = importlib.import_module("app.exporters." + fmt)
    return module.run()


@app.route("/plugin")
def plugin():
    # ruleid: python-unsafe-reflection
    mod = __import__(request.args["name"])
    return str(mod)


@app.route("/locate")
def locate():
    # ruleid: python-unsafe-reflection
    target = pydoc.locate(request.args["path"])
    return str(target)


def django_view(request):
    # ruleid: python-unsafe-reflection
    handler = globals()[request.GET["action"]]
    return handler(request)


@api.get("/run/{task}")
async def run_task(task: str):
    # ruleid: python-unsafe-reflection
    return importlib.import_module(task).main()


@app.route("/export-safe")
def export_safe():
    # ok: python-unsafe-reflection
    return EXPORTERS[request.args["format"]]()


@app.route("/fixed")
def fixed():
    # ok: python-unsafe-reflection
    return str(importlib.import_module("app.exporters.csv"))


def load_backend(path):
    # A dotted path from settings, not from a request.
    # ok: python-unsafe-reflection
    return importlib.import_module(path)


@app.route("/dispatch")
def dispatch():
    action = request.args["action"]
    # ruleid: python-unsafe-reflection
    first = getattr(handlers, action)()
    # ruleid: python-unsafe-reflection
    second = getattr(handlers, "do_" + request.form["step"], None)(request.form)
    # ok: python-unsafe-reflection
    third = getattr(handlers, "status")()
    if action in ("start", "stop"):
        # ok: python-unsafe-reflection
        fourth = getattr(handlers, action)()
    # Reading an attribute value without calling it.
    # ok: python-unsafe-reflection
    fifth = getattr(settings_object, "theme", request.args.get("theme"))
    return str([first, second, third, fifth])
