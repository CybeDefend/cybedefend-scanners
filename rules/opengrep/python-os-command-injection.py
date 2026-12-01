# Annotated test file for python-os-command-injection. Deliberately vulnerable: do not run.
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
