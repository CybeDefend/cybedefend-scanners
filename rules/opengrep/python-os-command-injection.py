# Annotated test file for python-os-command-injection. Deliberately vulnerable: do not run.
import json
import asyncio
import os
import shlex
import subprocess

import paramiko
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/ping")
def ping():
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + request.args["host"])
    return "ok"


@app.route("/lookup")
def lookup():
    domain = request.args.get("domain")
    # ruleid: python-os-command-injection
    return os.popen(f"nslookup {domain}").read()


@app.route("/sh")
def sh_dash_c():
    script = request.form["script"]
    # ruleid: python-os-command-injection
    subprocess.run(["/bin/bash", "-c", script])
    return "ok"


@app.route("/split")
def split():
    # ruleid: python-os-command-injection
    subprocess.run(shlex.split(request.args["cmd"]))
    return "ok"


@app.route("/exec")
def exec_program():
    prog = request.args["prog"]
    # ruleid: python-os-command-injection
    os.execvp(prog, [prog, "--version"])


@app.route("/spawn")
def spawn_program():
    # ruleid: python-os-command-injection
    os.spawnl(os.P_WAIT, request.args["prog"], "x")
    return "ok"


@app.route("/remote")
def remote():
    client = paramiko.SSHClient()
    client.connect("build.internal")
    # ruleid: python-os-command-injection
    client.exec_command("ls " + request.args["dir"])
    return "ok"


def django_view(request):
    # ruleid: python-os-command-injection
    os.system("rm -rf /tmp/%s" % request.GET["job"])


@api.post("/convert")
async def convert(filename: str):
    # ruleid: python-os-command-injection
    await asyncio.create_subprocess_exec("sh", "-c", "convert " + filename)


@app.route("/quoted")
def quoted():
    # ok: python-os-command-injection
    os.system("ping -c 1 " + shlex.quote(request.args["host"]))
    return "ok"


@app.route("/list")
def list_args():
    # The value is one argument of a fixed program: no shell parses it.
    # ok: python-os-command-injection
    subprocess.run(["ping", "-c", "1", request.args["host"]])
    return "ok"


@app.route("/port")
def port():
    p = int(request.args["port"])
    # ok: python-os-command-injection
    os.system(f"fuser {p}/tcp")
    return "ok"


@app.route("/constant")
def constant():
    # ok: python-os-command-injection
    os.system("uptime")
    return "ok"


def rotate_logs(path):
    # ok: python-os-command-injection
    os.system("logrotate " + path)


@app.route("/fixed-remote")
def fixed_remote():
    client = paramiko.SSHClient()
    # ok: python-os-command-injection
    client.exec_command("uptime")
    return "ok"


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
class PingHandler(RequestHandler):
    def get(self):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + self.get_argument("host"))

    def post(self, target):
        # The path argument of a Tornado handler comes from the URL.
        # ruleid: python-os-command-injection
        os.system("dig " + target)


class CacheHelper:
    def get(self, key):
        # Not a request handler: key is not request data.
        # ok: python-os-command-injection
        os.system("echo " + key)


async def aio_ping(request):
    host = request.match_info["host"]
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + host)


async def aio_whois(request):
    # ruleid: python-os-command-injection
    return os.popen("whois " + request.query["domain"]).read()


async def aio_convert(request):
    form = await request.post()
    # ruleid: python-os-command-injection
    os.system("convert " + form["file"] + " out.png")


def pyramid_host(request):
    # ruleid: python-os-command-injection
    os.system("host " + request.matchdict["name"])


def bottle_view():
    # ruleid: python-os-command-injection
    os.system("finger " + request.forms.get("user"))


class PrinterResource:
    def on_get(self, req, resp, name):
        # Falcon path parameters are not sources: anchoring on every responder signature costs too much scan time.
        # todoruleid: python-os-command-injection
        os.system("lpstat -p " + name)

    def on_post(self, req, resp):
        # ruleid: python-os-command-injection
        os.system("lp -d " + req.get_param("printer"))
        # ruleid: python-os-command-injection
        os.system("lpq -P " + req.media["queue"])


def lambda_handler(event, context):
    params = event["queryStringParameters"]
    # ruleid: python-os-command-injection
    os.system("nslookup " + params["domain"])
    body = json.loads(event["body"])
    # ruleid: python-os-command-injection
    os.popen("echo " + body["msg"]).read()
    # ok: python-os-command-injection
    os.system("nslookup " + shlex.quote(params["domain"]))


def worker(record):
    # A dict that is not the Lambda event.
    # ok: python-os-command-injection
    os.system("echo " + record["body"])
