# Annotated test file for python-mcp-tool-path-traversal. Deliberately vulnerable: do not run.
import os
import shutil
from pathlib import Path

import aiofiles
from fastmcp import FastMCP
from langchain_core.tools import tool
from mcp.server import Server

mcp = FastMCP("files")
server = Server("files")
ROOT = Path("/srv/workspace").resolve()
BASE_DIR = "/srv/workspace"


@mcp.tool()
def read_file(path: str) -> str:
    # ruleid: python-mcp-tool-path-traversal
    with open(path) as f:
        return f.read()


@mcp.tool
async def read_note(name: str) -> str:
    full = os.path.join(BASE_DIR, name)
    # ruleid: python-mcp-tool-path-traversal
    async with aiofiles.open(full) as f:
        return await f.read()


@mcp.tool()
def write_file(path: str, content: str) -> str:
    target = ROOT / path
    # ruleid: python-mcp-tool-path-traversal
    target.write_text(content)
    return "written"


@mcp.tool()
def delete(path: str) -> str:
    # ruleid: python-mcp-tool-path-traversal
    shutil.rmtree(Path(BASE_DIR, path))
    return "deleted"


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    src = arguments["source"]
    # ruleid: python-mcp-tool-path-traversal
    shutil.move(src, "/srv/archive/")


@tool
def cat(filename: str) -> str:
    """LangChain tool reading a file."""
    # ruleid: python-mcp-tool-path-traversal
    return Path(filename).read_text()


@mcp.tool()
def list_dir(folder: str) -> list[str]:
    # ruleid: python-mcp-tool-path-traversal
    return os.listdir(folder)


@mcp.tool()
def read_confined(path: str) -> str:
    resolved = (ROOT / path).resolve()
    if not resolved.is_relative_to(ROOT):
        raise ValueError("outside the workspace")
    # ok: python-mcp-tool-path-traversal
    return resolved.read_text()


@mcp.tool()
def read_realpath(path: str) -> str:
    full = os.path.realpath(os.path.join(BASE_DIR, path))
    if not full.startswith(BASE_DIR + os.sep):
        raise ValueError("outside the workspace")
    # ok: python-mcp-tool-path-traversal
    with open(full) as f:
        return f.read()


@mcp.tool()
def read_validated(path: str) -> str:
    safe = validate_path(path)
    # ok: python-mcp-tool-path-traversal
    return open(safe).read()


@mcp.tool()
def basename_only(filename: str) -> str:
    # ok: python-mcp-tool-path-traversal
    return open(os.path.join(BASE_DIR, os.path.basename(filename))).read()


@mcp.tool()
def page(number: int) -> str:
    # ok: python-mcp-tool-path-traversal
    return open(f"{BASE_DIR}/page-{number}.md").read()


@mcp.tool()
def replace_text(text: str) -> str:
    # str.replace is not a file operation.
    # ok: python-mcp-tool-path-traversal
    return text.replace("a", "b")


@mcp.tool()
def workspace_model(workspace_dir: str) -> str:
    # A fixed file name in a model-chosen folder.
    # ok: python-mcp-tool-path-traversal
    return open(os.path.join(workspace_dir, "model.json")).read()


@mcp.tool()
def fixed() -> str:
    # ok: python-mcp-tool-path-traversal
    return open("/srv/workspace/README.md").read()


def not_a_tool(path):
    # ok: python-mcp-tool-path-traversal
    return open(path).read()


@mcp.tool()
def read_checked(path: str) -> str:
    """The resolved path is compared with the allowed roots by a helper."""
    resolved = os.path.realpath(path)
    if not _path_within(resolved, ALLOWED_ROOTS):
        return "outside the project"
    # ok: python-mcp-tool-path-traversal
    with open(resolved, "r") as handle:
        return handle.read()


@mcp.resource("notes://{name}")
def read_note(name: str) -> str:
    """The URI part of a resource template is sent by the client."""
    # ruleid: python-mcp-tool-path-traversal
    with open("/srv/notes/" + name) as handle:
        return handle.read()


@mcp.resource("notes://index")
def read_index() -> str:
    """A fixed resource."""
    # ok: python-mcp-tool-path-traversal
    with open("/srv/notes/index.md") as handle:
        return handle.read()


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-mcp-tool-path-traversal
    return open(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-mcp-tool-path-traversal
    return open(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "/srv/workspace/notes.txt"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@mcp.tool()
def xf_caller(v: str) -> str:
    _xf_sink(v)
    _xf_sink_fixed_callers("/srv/workspace/notes.txt")
    # The helper returns its argument.
    # ruleid: python-mcp-tool-path-traversal
    open(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-mcp-tool-path-traversal
    open(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-mcp-tool-path-traversal
    open(_xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-mcp-tool-path-traversal
    open(_xf_allowed(v))
    return "done"


# --- Tools written as a class: the model fills in the arguments of _run / forward ---

from crewai.tools import BaseTool


class ReadTool(BaseTool):
    def _run(self, file_path: str) -> str:
        # ruleid: python-mcp-tool-path-traversal
        with open(file_path) as handle:
            return handle.read()


class ReadFixedTool(BaseTool):
    def _run(self, section: str) -> str:
        # ok: python-mcp-tool-path-traversal
        with open("/srv/docs/index.md") as handle:
            return handle.read() + section
