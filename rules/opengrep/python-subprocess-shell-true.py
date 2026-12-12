# Annotated test file for python-subprocess-shell-true. Deliberately vulnerable: do not run.
import asyncio
import shlex
import subprocess
import subprocess as sp

from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/ping")
def ping():
    host = request.args["host"]
    cmd = "ping -c 1 " + host
    # ruleid: python-subprocess-shell-true
    subprocess.run(cmd, shell=True)
    return "ok"


@app.route("/archive/<name>")
def archive(name):
    # ruleid: python-subprocess-shell-true
    return subprocess.check_output(f"tar czf {name}.tgz {name}", shell=True)


@app.route("/grep")
def grep():
    pattern = request.form.get("pattern")
    # ruleid: python-subprocess-shell-true
    proc = sp.Popen("grep %s /var/log/app.log" % pattern, shell=True, stdout=sp.PIPE)
    return proc.communicate()[0]


@app.route("/kw")
def keyword_args():
    # ruleid: python-subprocess-shell-true
    subprocess.call(args="echo {}".format(request.args["msg"]), shell=True)
    return "ok"


@app.route("/getoutput")
def getoutput():
    # ruleid: python-subprocess-shell-true
    return subprocess.getoutput("whois " + request.args["domain"])


def django_view(request):
    # ruleid: python-subprocess-shell-true
    subprocess.check_call("convert " + request.POST["file"] + " out.png", shell=True)


@api.get("/dig")
async def dig(domain: str):
    # ruleid: python-subprocess-shell-true
    proc = await asyncio.create_subprocess_shell(f"dig {domain}")
    return {"rc": await proc.wait()}


@app.route("/ping-list")
def ping_list():
    # ok: python-subprocess-shell-true
    subprocess.run(["ping", "-c", "1", request.args["host"]])
    return "ok"


@app.route("/ping-no-shell")
def ping_no_shell():
    # ok: python-subprocess-shell-true
    subprocess.run("ping -c 1 " + request.args["host"], shell=False)
    return "ok"


@app.route("/quoted")
def quoted():
    host = shlex.quote(request.args["host"])
    # ok: python-subprocess-shell-true
    subprocess.run(f"ping -c 1 {host}", shell=True)
    return "ok"


@app.route("/count")
def count():
    n = int(request.args["n"])
    # ok: python-subprocess-shell-true
    subprocess.run(f"seq {n}", shell=True)
    return "ok"


@app.route("/constant")
def constant():
    # ok: python-subprocess-shell-true
    subprocess.call("ls -l /tmp", shell=True)
    return "ok"


def nightly_backup(settings):
    # A command built from configuration, not from a request.
    # ok: python-subprocess-shell-true
    subprocess.run(f"pg_dump {settings.DB_NAME} > /backup/db.sql", shell=True)


@app.route("/more-shell")
def more_shell():
    parts = ["convert"]
    parts.append(request.args.get("file", ""))
    # ruleid: python-subprocess-shell-true
    subprocess.run(" ".join(parts), shell=True)
    raw = request.args.get("host", "")
    host = raw[:253]
    # ruleid: python-subprocess-shell-true
    subprocess.check_output("ping -c 1 " + host, shell=True)
    count = int(request.args.get("count", "1"))
    # ok: python-subprocess-shell-true
    subprocess.run("ping -c %d example.org" % count, shell=True)
    # ok: python-subprocess-shell-true
    subprocess.run(["ping", "-c", "1", host])
    return "ok"


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-subprocess-shell-true
    return subprocess.run("ping -c 1 " + value, shell=True)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-subprocess-shell-true
    return subprocess.run("ping -c 1 " + value, shell=True)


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
    # ruleid: python-subprocess-shell-true
    subprocess.run("ping -c 1 " + _xf_same(v), shell=True)
    # The helper returns a fixed value.
    # ok: python-subprocess-shell-true
    subprocess.run("ping -c 1 " + _xf_fixed(v), shell=True)
    # The helper converts the value to a number.
    # ok: python-subprocess-shell-true
    subprocess.run("ping -c 1 " + _xf_number(v), shell=True)
    # The helper refuses a value outside a fixed list.
    # ok: python-subprocess-shell-true
    subprocess.run("ping -c 1 " + _xf_allowed(v), shell=True)
    return "done"
