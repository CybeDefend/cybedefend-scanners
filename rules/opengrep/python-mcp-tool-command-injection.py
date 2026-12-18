# Annotated test file for python-mcp-tool-command-injection. Deliberately vulnerable: do not run.
import asyncio
import os
import shlex
import subprocess
from typing import Annotated, Literal, Optional

import paramiko
from agents import function_tool
from fastmcp import Context, FastMCP
from langchain_core.tools import tool
from mcp.server import Server
from mcp.server.fastmcp import FastMCP as OfficialFastMCP
from pydantic import Field

mcp = FastMCP("ops")
official = OfficialFastMCP("ops")
server = Server("ops")
ALLOWED_SERVICES = {"nginx", "redis"}


@mcp.tool()
def run_command(command: str) -> str:
    # ruleid: python-mcp-tool-command-injection
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@mcp.tool
async def git_log(branch: str, ctx: Context) -> str:
    cmd = f"git log --oneline {branch}"
    # ruleid: python-mcp-tool-command-injection
    return os.popen(cmd).read()


@official.tool(name="grep", description="Search files")
async def grep(pattern: Annotated[str, Field(description="regex")], path: str = ".") -> str:
    # ruleid: python-mcp-tool-command-injection
    proc = await asyncio.create_subprocess_shell("grep -rn '" + pattern + "' " + path)
    out, _ = await proc.communicate()
    return out.decode()


@server.call_tool()
async def handle_call_tool(name: str, arguments: dict):
    if name == "ping":
        host = arguments["host"]
        # ruleid: python-mcp-tool-command-injection
        os.system("ping -c 1 %s" % host)


@mcp.tool()
def remote(host: str, command: str) -> str:
    ssh = paramiko.SSHClient()
    ssh.connect("bastion.internal")
    # ruleid: python-mcp-tool-command-injection
    _, out, _ = ssh.exec_command(command)
    return out.read().decode()


@mcp.tool()
def bash(script: str) -> str:
    # ruleid: python-mcp-tool-command-injection
    return subprocess.check_output(["bash", "-c", script], text=True)


@tool
def shell_tool(cmd: str) -> str:
    """LangChain tool: the model fills cmd."""
    # ruleid: python-mcp-tool-command-injection
    return subprocess.getoutput(cmd)


@function_tool
def disk_usage(folder: str) -> str:
    # ruleid: python-mcp-tool-command-injection
    return subprocess.run(shlex.split("du -sh " + folder), capture_output=True, text=True).stdout


@mcp.tool()
def restart(service: str) -> str:
    if service not in ALLOWED_SERVICES:
        raise ValueError("unknown service")
    # ok: python-mcp-tool-command-injection
    return subprocess.run(f"systemctl restart {service}", shell=True, check=True)


@mcp.tool()
def quoted(path: str) -> str:
    # ok: python-mcp-tool-command-injection
    return subprocess.run("wc -l " + shlex.quote(path), shell=True, capture_output=True).stdout


@mcp.tool()
def argv(branch: str) -> str:
    # A fixed program and the value as one argument: no shell parses it.
    # ok: python-mcp-tool-command-injection
    return subprocess.run(["git", "checkout", branch], capture_output=True, text=True).stdout


@mcp.tool()
def kill(pid: int, signal: Optional[int] = 15) -> str:
    # ok: python-mcp-tool-command-injection
    os.system(f"kill -{signal} {pid}")
    return "done"


@mcp.tool()
def mode(level: Literal["fast", "full"]) -> str:
    # The SDK rejects any value outside the Literal choices.
    # ok: python-mcp-tool-command-injection
    return subprocess.run(f"scan --{level}", shell=True, capture_output=True).stdout


@mcp.tool()
def uptime(verbose: bool = False) -> str:
    # ok: python-mcp-tool-command-injection
    return subprocess.run("uptime", shell=True, capture_output=True).stdout


@mcp.tool()
def lines(count: str) -> str:
    n = int(count)
    # ok: python-mcp-tool-command-injection
    return os.popen(f"tail -n {n} /var/log/app.log").read()


@mcp.resource("config://{key}")
def config(key: str) -> str:
    # A resource template is not a tool call; the URI comes from the client.
    # ok: python-mcp-tool-command-injection
    return os.popen("printenv APP_MODE").read()


def helper(command):
    # Not a tool: arguments come from the code that calls it.
    # ok: python-mcp-tool-command-injection
    os.system(command)


@mcp.tool()
def run_split(command: str, target: str) -> str:
    """The first word of the string is the program."""
    # ruleid: python-mcp-tool-command-injection
    first = subprocess.check_output(command.split())
    # ruleid: python-mcp-tool-command-injection
    second = subprocess.run([command, "--version"], capture_output=True)
    # A fixed program with the value as one argument.
    # ok: python-mcp-tool-command-injection
    third = subprocess.run(["ping", "-c", "1", target], capture_output=True)
    if command in ("uptime", "whoami"):
        # ok: python-mcp-tool-command-injection
        fourth = subprocess.run([command], capture_output=True)
    return str(first) + str(second) + str(third)


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-mcp-tool-command-injection
    return subprocess.run("ping -c 1 " + value, shell=True)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-mcp-tool-command-injection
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


@mcp.tool()
def xf_caller(v: str) -> str:
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-mcp-tool-command-injection
    subprocess.run("ping -c 1 " + _xf_same(v), shell=True)
    # The helper returns a fixed value.
    # ok: python-mcp-tool-command-injection
    subprocess.run("ping -c 1 " + _xf_fixed(v), shell=True)
    # The helper converts the value to a number.
    # ok: python-mcp-tool-command-injection
    subprocess.run("ping -c 1 " + _xf_number(v), shell=True)
    # The helper refuses a value outside a fixed list.
    # ok: python-mcp-tool-command-injection
    subprocess.run("ping -c 1 " + _xf_allowed(v), shell=True)
    return "done"


# --- Tools written as a class: the model fills in the arguments of _run / forward ---

from langchain_core.tools import BaseTool


class PingTool(BaseTool):
    name: str = "ping"

    def _run(self, host: str) -> str:
        # ruleid: python-mcp-tool-command-injection
        return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout.decode()

    async def _arun(self, host: str) -> str:
        # ruleid: python-mcp-tool-command-injection
        proc = await asyncio.create_subprocess_shell("ping -c 1 " + host)
        return str(await proc.wait())

    def _format(self, host: str) -> str:
        # ok: python-mcp-tool-command-injection
        return subprocess.run("ping -c 1 " + host, shell=True, capture_output=True).stdout.decode()


class PingListTool(BaseTool):
    def _run(self, host: str) -> str:
        # ok: python-mcp-tool-command-injection
        return subprocess.run(["ping", "-c", "1", host], capture_output=True).stdout.decode()
