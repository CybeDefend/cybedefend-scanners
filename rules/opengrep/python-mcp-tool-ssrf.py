# Annotated test file for python-mcp-tool-ssrf. Deliberately vulnerable: do not run.
import urllib.parse
import urllib.request

import httpx
import requests
from fastmcp import FastMCP
from mcp.server import Server

mcp = FastMCP("web")
server = Server("web")
API_BASE = "https://api.weather.gov"
ALLOWED_HOSTS = {"docs.python.org", "pypi.org"}
client = httpx.AsyncClient(base_url=API_BASE)


@mcp.tool()
def fetch(url: str) -> str:
    # ruleid: python-mcp-tool-ssrf
    return requests.get(url, timeout=10).text


@mcp.tool
async def fetch_async(url: str) -> str:
    async with httpx.AsyncClient() as http:
        # ruleid: python-mcp-tool-ssrf
        resp = await http.get(url)
    return resp.text


@server.call_tool()
async def call_tool(name: str, arguments: dict):
    target = arguments["url"]
    # ruleid: python-mcp-tool-ssrf
    with urllib.request.urlopen(target) as r:
        return r.read()


@mcp.tool()
def webhook(endpoint: str, payload: str) -> int:
    # ruleid: python-mcp-tool-ssrf
    return requests.post("http://" + endpoint + "/hook", data=payload).status_code


@mcp.tool()
async def via_client(url: str) -> str:
    # A module-level client with a generic name is not recognised.
    # todoruleid: python-mcp-tool-ssrf
    r = await client.get(url)
    return r.text


@mcp.tool()
def via_session(url: str) -> str:
    http_session = requests.Session()
    # ruleid: python-mcp-tool-ssrf
    return http_session.get(url).text


@mcp.tool()
def cache_get(key: str) -> str:
    # A cache client is not an HTTP client.
    # ok: python-mcp-tool-ssrf
    return memcache_client.get(key)


@mcp.tool()
async def search(query: str, intent: str) -> str:
    url = add_intent(f"{API_BASE}/search?q=1", intent)
    async with httpx.AsyncClient() as client:
        # ok: python-mcp-tool-ssrf
        return (await client.post(url, json={"q": query})).text


@mcp.tool()
async def forecast(lat: str, lon: str) -> str:
    # The host is fixed: the arguments only fill the path.
    # ok: python-mcp-tool-ssrf
    r = await client.get(f"/points/{lat},{lon}")
    return r.text


@mcp.tool()
def alerts(state: str) -> str:
    # ok: python-mcp-tool-ssrf
    return requests.get(f"https://api.weather.gov/alerts/active/area/{state}").text


@mcp.tool()
def alerts_base(state: str) -> str:
    # ok: python-mcp-tool-ssrf
    return requests.get(API_BASE + "/alerts/active/area/" + state).text


@mcp.tool()
def allowed(url: str) -> str:
    if urllib.parse.urlparse(url).hostname in ALLOWED_HOSTS:
        # ok: python-mcp-tool-ssrf
        return requests.get(url).text
    return "host not allowed"


@mcp.tool()
def validated(url: str) -> str:
    validate_url(url)
    # ok: python-mcp-tool-ssrf
    return requests.get(url).text


@mcp.tool()
def query(term: str) -> str:
    # ok: python-mcp-tool-ssrf
    return requests.get("https://pypi.org/search/", params={"q": term}).text


def not_a_tool(url):
    # ok: python-mcp-tool-ssrf
    return requests.get(url).text


_ROLE_REQUESTS = {}
pending_requests = {}
webhooks = {}


@mcp.tool()
def get_role_request(request_id: str) -> str:
    """A dictionary lookup, not an HTTP call."""
    # ok: python-mcp-tool-ssrf
    req = _ROLE_REQUESTS.get(request_id)
    # ok: python-mcp-tool-ssrf
    other = pending_requests.get(request_id)
    # ok: python-mcp-tool-ssrf
    hook = webhooks.get(request_id)
    return str(req or other or hook)


@mcp.tool()
def fetch_with_named_client(url: str) -> str:
    """Clients whose name says HTTP."""
    # ruleid: python-mcp-tool-ssrf
    first = http_client.get(url)
    # ruleid: python-mcp-tool-ssrf
    second = requests_session.get(url)
    return first.text + second.text


@mcp.tool()
def fetch_sliced(url: str) -> str:
    """The slice of the argument is still the argument."""
    target = url[:2048]
    # The engine drops taint on a slice; the rule only recovers it when the
    # sliced variable was assigned in the function, not for a parameter.
    # todoruleid: python-mcp-tool-ssrf
    first = requests.get(target).text
    address = url.strip()
    cut = address[:2048]
    # ruleid: python-mcp-tool-ssrf
    return first + requests.get(cut).text


@mcp.tool()
def fetch_allowlisted_host(url: str) -> str:
    """The host is read into a variable and compared with the allowlist."""
    host = urllib.parse.urlparse(url).hostname
    if host not in ALLOWED_HOSTS:
        return "host not allowed"
    # ok: python-mcp-tool-ssrf
    return requests.get(url, timeout=5).text


@mcp.tool()
def fetch_scheme_checked(url: str) -> str:
    """Only the scheme is looked at."""
    parts = urllib.parse.urlparse(url)
    if parts.scheme != "https":
        return "https only"
    # ruleid: python-mcp-tool-ssrf
    return requests.get(url, timeout=5).text


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-mcp-tool-ssrf
    return requests.get(value, timeout=10)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-mcp-tool-ssrf
    return requests.get(value, timeout=10)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "https://api.example.com/status"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@mcp.tool()
def xf_caller(v: str) -> str:
    _xf_sink(v)
    _xf_sink_fixed_callers("https://api.example.com/status")
    # The helper returns its argument.
    # ruleid: python-mcp-tool-ssrf
    requests.get(_xf_same(v), timeout=10)
    # The helper returns a fixed value.
    # ok: python-mcp-tool-ssrf
    requests.get(_xf_fixed(v), timeout=10)
    # The helper converts the value to a number.
    # ok: python-mcp-tool-ssrf
    requests.get(_xf_number(v), timeout=10)
    # The helper refuses a value outside a fixed list.
    # ok: python-mcp-tool-ssrf
    requests.get(_xf_allowed(v), timeout=10)
    return "done"


# --- Tools written as a class: the model fills in the arguments of _run / forward ---

from crewai.tools import BaseTool
from smolagents import Tool


class ScrapeTool(BaseTool):
    name: str = "scrape"

    def _run(self, website_url: str) -> str:
        # ruleid: python-mcp-tool-ssrf
        return requests.get(website_url, timeout=15).text

    def describe(self, website_url: str) -> str:
        # Not the method the framework calls with the model's arguments.
        # ok: python-mcp-tool-ssrf
        return requests.get(website_url, timeout=15).text


class VisitTool(Tool):
    name = "visit"

    def forward(self, url: str) -> str:
        # ruleid: python-mcp-tool-ssrf
        return requests.get(url, timeout=15).text


class FixedTool(BaseTool):
    def _run(self, topic: str) -> str:
        # ok: python-mcp-tool-ssrf
        return requests.get("https://api.example.com/news", params={"q": topic}, timeout=15).text


class Loader:
    def _run(self, url: str) -> str:
        # Not a tool class.
        # ok: python-mcp-tool-ssrf
        return requests.get(url, timeout=15).text
