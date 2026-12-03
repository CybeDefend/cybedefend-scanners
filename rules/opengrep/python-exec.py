# Annotated test file for python-exec. Deliberately vulnerable: do not run.
import re
import code

from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/run", methods=["POST"])
def run_snippet():
    # ruleid: python-exec
    exec(request.form["code"])
    return "ok"


@app.route("/run2", methods=["POST"])
def run_built():
    name = request.args.get("name")
    source = "result = " + name
    scope = {}
    # ruleid: python-exec
    exec(source, {"__builtins__": {}}, scope)
    return str(scope["result"])


@app.route("/run3", methods=["POST"])
def run_compiled():
    compiled = compile(request.get_data(as_text=True), "<input>", "exec")
    # ruleid: python-exec
    exec(compiled)
    return "ok"


@app.route("/console", methods=["POST"])
def console():
    interp = code.InteractiveInterpreter()
    # ruleid: python-exec
    interp.runsource(request.json["src"])
    return "ok"


def django_view(request):
    # ruleid: python-exec
    exec(f"value = {request.POST['v']}")


@api.post("/hook")
async def hook(script: str):
    # ruleid: python-exec
    exec(script)


@app.route("/fixed")
def run_constant():
    # ok: python-exec
    exec("x = 1")
    return "ok"


ACTIONS = {"start": lambda: "started", "stop": lambda: "stopped"}


@app.route("/dispatch")
def dispatch():
    # ok: python-exec
    return ACTIONS[request.args["action"]]()


@app.route("/count")
def counted():
    n = int(request.args["n"])
    # ok: python-exec
    exec(f"total = {n}")
    return "ok"


def load_plugin(path):
    with open(path) as fh:
        # Code read from a file of the deployment, not from a request.
        # ok: python-exec
        exec(fh.read())


@app.route("/compiled")
def compiled():
    source = request.form.get("source", "")
    code_object = compile(source, "<form>", "exec")
    namespace = {}
    # ruleid: python-exec
    exec(code_object, namespace)
    # ok: python-exec
    fixed = compile("result = 1 + 1", "<fixed>", "exec")
    # re.compile is a regular expression, not Python code.
    # ok: python-exec
    pattern = re.compile(source)
    return str(namespace.get("result")) + str(fixed) + pattern.pattern


@app.route("/exec-sliced")
def exec_sliced():
    raw = request.form.get("source", "")
    body = raw[len("py:"):]
    # ruleid: python-exec
    exec(body)
    return "done"
