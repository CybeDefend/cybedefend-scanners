# Annotated test file for python-os-command-injection. Deliberately vulnerable: do not run.
import argparse
import html
import io
import json
import asyncio
import os
import shlex
import subprocess

import requests
import sanic.request
import starlette.requests
import tornado.web
from django.contrib.auth.decorators import login_required
from django.views import View
from flask_restful import Resource, reqparse
from rest_framework.decorators import api_view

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


@app.route("/argv-append")
def argv_append():
    host = request.args.get("host")
    argv = []
    if os.name == "nt":
        argv.append("cmd.exe")
        argv.append("-c")
    else:
        argv.append("sh")
        argv.append("-c")
    # ruleid: python-os-command-injection
    argv.append(f"ping -c 1 {host}")
    return subprocess.run(argv, capture_output=True).stdout


@app.route("/argv-append-flat")
def argv_append_flat():
    argv = ["bash", "-c"]
    # ruleid: python-os-command-injection
    argv.append("nslookup " + request.form["domain"])
    subprocess.run(argv)
    fixed = ["bash", "-c"]
    # ok: python-os-command-injection
    fixed.append("nslookup example.org")
    # One element of an argument list that does not go through a shell.
    plain = ["nslookup"]
    # ok: python-os-command-injection
    plain.append(request.form["domain"])
    subprocess.run(plain)
    return "ok"


@app.route("/sliced")
def sliced():
    raw = request.args.get("target")
    # A slice keeps the request value.
    target = raw[1:]
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + target)
    width = int(request.args.get("width"))
    banner = "----------"[:width]
    # ok: python-os-command-injection
    os.system("echo " + banner)
    return "ok"


@app.route("/joined-parts")
def joined_parts():
    parts = ["tar", "czf", "/tmp/out.tgz"]
    parts.append(request.args["dir"])
    # ruleid: python-os-command-injection
    os.system(" ".join(parts))
    quoted = ["tar", "czf", "/tmp/out.tgz"]
    quoted.append(shlex.quote(request.args["dir"]))
    # ok: python-os-command-injection
    os.system(" ".join(quoted))
    return "ok"


@app.route("/program-choice")
def program_choice():
    tool = request.args.get("tool")
    # ruleid: python-os-command-injection
    subprocess.run([tool, "--version"])
    # ruleid: python-os-command-injection
    subprocess.check_output(request.args["cmd"].split())
    # The program is fixed; the request value is one argument.
    # ok: python-os-command-injection
    subprocess.run(["convert", request.args["file"], "out.png"])
    if tool in ("convert", "identify"):
        # ok: python-os-command-injection
        subprocess.run([tool, "--version"])
    return "ok"


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-os-command-injection
    return os.system("ping -c 1 " + value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-os-command-injection
    return os.system("ping -c 1 " + value)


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
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + _xf_same(v))
    # The helper returns a fixed value.
    # ok: python-os-command-injection
    os.system("ping -c 1 " + _xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-os-command-injection
    os.system("ping -c 1 " + _xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-os-command-injection
    os.system("ping -c 1 " + _xf_allowed(v))
    return "done"


# --- Request sources of more frameworks ---


# Django REST framework function view: the URL keyword argument.
@api_view(["GET"])
def drf_project_configure(request, project_name):
    # ruleid: python-os-command-injection
    os.system("gerapy generate " + project_name)


# Django function view behind a view decorator.
@login_required
def dj_export(request, name=None):
    # ruleid: python-os-command-injection
    os.system("export " + name)


# A numeric identifier of the URL is not followed.
@login_required
def dj_restart(request, pk, worker_id):
    # ok: python-os-command-injection
    os.system("restart " + str(pk) + " " + str(worker_id))


# A helper that takes the request and a server-side object is not a view.
def dj_helper(request, obj):
    # ok: python-os-command-injection
    os.system("touch " + obj)


# Django class-based view: the URL keyword argument of the verb method.
class DjSlugView(View):
    def get(self, request, slug):
        # ruleid: python-os-command-injection
        os.system("render " + slug)

    def render_page(self, request, slug):
        # ok: python-os-command-injection
        os.system("render " + slug)


# Flask-RESTful: the arguments a RequestParser reads from the request.
class RestfulDb(Resource):
    def post(self):
        parser = reqparse.RequestParser()
        parser.add_argument("db_name", required=True, type=str)
        args = parser.parse_args()
        # ruleid: python-os-command-injection
        os.system("createdb " + args["db_name"])


# argparse reads the command line, not the request.
def cli_main():
    cli = argparse.ArgumentParser()
    cli.add_argument("name")
    options = cli.parse_args()
    # ok: python-os-command-injection
    os.system("createdb " + options.name)


# Tornado: URL groups of the route, and the JSON body of a Jupyter handler.
class TornadoBuild(tornado.web.RequestHandler):
    def get(self):
        # ruleid: python-os-command-injection
        os.system("build " + self.path_kwargs["name"])

    def post(self):
        body = self.get_json_body()
        # ruleid: python-os-command-injection
        os.system("build " + body["target"])


# The request object under another parameter name, known by its annotation.
async def sanic_handler(req: sanic.request.Request):
    # ruleid: python-os-command-injection
    os.system("index " + req.json["kb_id"])


async def starlette_handler(r: starlette.requests.Request):
    payload = await r.json()
    # ruleid: python-os-command-injection
    os.system("index " + payload["kb_id"])


def _typed_safe_get(req: starlette.requests.Request, attr):
    if attr in req.form:
        return req.form.getlist(attr)[0]
    return None


async def sanic_handler_helper(req: sanic.request.Request):
    kb = _typed_safe_get(req, "kb_id")
    # ruleid: python-os-command-injection
    os.system("index " + kb)


# A response of an outgoing call kept in a variable named req.
def outgoing_response():
    req = requests.get("https://example.com/version")
    # ok: python-os-command-injection
    os.system("echo " + req.text)


# --- Values that keep their danger ---


# HTML escaping does not remove shell metacharacters.
@app.route("/esc")
def html_escaped():
    name = html.escape(request.args["name"])
    # ruleid: python-os-command-injection
    os.system("ls " + name)


# A text buffer keeps what was written to it.
@app.route("/buf")
def string_buffer():
    buf = io.StringIO()
    buf.write("ls ")
    buf.write(request.args["dir"])
    # ruleid: python-os-command-injection
    os.system(buf.getvalue())


@app.route("/buf-fixed")
def string_buffer_fixed():
    buf = io.StringIO()
    buf.write("ls ")
    buf.write("/srv")
    # ok: python-os-command-injection
    os.system(buf.getvalue())


# --- Request values of other frameworks (pass 3 inventory) ---

from http.server import BaseHTTPRequestHandler

import falcon
from bottle import route as bottle_route
from chalice import Chalice
from channels.generic.websocket import WebsocketConsumer
from flask.views import MethodView
from flask_restful import Resource

chalice_app = Chalice(app_name="tools")


class FalconPing:
    def on_get(self, req, resp, host):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + host)

    def on_post(self, req, resp):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + req.get_json()["host"])

    def helper(self, req, resp, host):
        # Not a responder: nothing says the framework calls it.
        # ok: python-os-command-injection
        os.system("ping -c 1 " + host)


class PingResource(Resource):
    def get(self, host):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + host)


class PingView(MethodView):
    def post(self, host):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + host)

    def describe(self, host):
        # ok: python-os-command-injection
        os.system("ping -c 1 " + host)


class PingHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + self.path.rsplit("/", 1)[-1])

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + self.rfile.read(length).decode())
        # ok: python-os-command-injection
        os.system("ping -c 1 " + self.server.default_host)


class PingConsumer(WebsocketConsumer):
    def receive(self, text_data=None, bytes_data=None):
        # ruleid: python-os-command-injection
        os.system("ping -c 1 " + text_data)

    def disconnect(self, close_code):
        # ok: python-os-command-injection
        os.system("logger closed " + str(int(close_code)))


@chalice_app.route("/ping")
def chalice_ping():
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + chalice_app.current_request.query_params["host"])
    # ok: python-os-command-injection
    os.system("ping -c 1 " + chalice_app.app_name)


@bottle_route("/ping/<host>")
def bottle_ping(host):
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + host)


@app.route("/ping-path")
def ping_path():
    # ruleid: python-os-command-injection
    os.system("logger visited " + request.full_path)
    # ruleid: python-os-command-injection
    os.system("logger visited " + request.get_full_path())
    # ok: python-os-command-injection
    os.system("logger visited " + request.method)


# --- Other ways to run a command string (pass 3 inventory) ---

import pexpect
import pty
from fabric import Connection


@app.route("/other-runners")
def other_runners():
    host = request.args["host"]
    # ruleid: python-os-command-injection
    child = pexpect.spawn("ssh " + host)
    # ruleid: python-os-command-injection
    out = docker_container.exec_run("ping -c 1 " + host)
    remote = Connection("build.internal")
    # ruleid: python-os-command-injection
    remote.run("deploy " + host)
    # ruleid: python-os-command-injection
    pty.spawn(request.args["program"])
    # ok: python-os-command-injection
    remote.run("uptime")
    # ok: python-os-command-injection
    fixed = pexpect.spawn("ssh", [host])
    # ok: python-os-command-injection
    job_queue.run("deploy " + host)
    return str(child) + str(out) + str(fixed)


# --- match/case bindings and PEP 695 type parameters (Opengrep 2.2.0) ---


@app.route("/match-case")
def match_case():
    match request.args.get("host"):
        case str(host):
            # ruleid: python-os-command-injection
            os.system("ping -c 1 " + host)
        case _:
            # ok: python-os-command-injection
            os.system("ping -c 1 localhost")
    match request.get_json():
        case {"host": target}:
            # ruleid: python-os-command-injection
            os.system("ping -c 1 " + target)


def passthrough[T](value: T) -> T:
    return value


@app.route("/generic-helper")
def generic_helper():
    # ruleid: python-os-command-injection
    os.system("ping -c 1 " + passthrough(request.args["host"]))
    # ok: python-os-command-injection
    os.system("ping -c 1 " + passthrough("localhost"))
