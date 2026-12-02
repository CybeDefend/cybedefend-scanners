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
