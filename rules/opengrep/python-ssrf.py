# Annotated test file for python-ssrf. Deliberately vulnerable: do not run.
import urllib.request
from urllib.parse import urlparse

import httpx
import requests
from django.conf import settings
from fastapi import FastAPI
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()
API_BASE = "https://api.example.com"
ALLOWED_HOSTS = {"images.example.com"}


@app.route("/fetch")
def fetch():
    url = request.args["url"]
    # ruleid: python-ssrf
    return requests.get(url, timeout=5).text


@app.route("/proxy")
def proxy():
    # ruleid: python-ssrf
    return requests.post(request.json["target"], json={"a": 1}, timeout=5).text


@app.route("/host")
def host():
    # ruleid: python-ssrf
    return requests.get(f"https://{request.args['host']}/status", timeout=5).text


@app.route("/open")
def open_url():
    # ruleid: python-ssrf
    return urllib.request.urlopen(request.args.get("u")).read()


@app.route("/session")
def with_session():
    s = requests.Session()
    # ruleid: python-ssrf
    return s.get(request.args["callback"], timeout=5).text


def django_view(request):
    with httpx.Client() as client:
        # ruleid: python-ssrf
        return client.get(request.POST["webhook"]).text


@api.get("/preview")
async def preview(link: str):
    async with httpx.AsyncClient() as client:
        # ruleid: python-ssrf
        r = await client.get(link)
    return {"len": len(r.text)}


@app.route("/generic")
def generic():
    # ruleid: python-ssrf
    return requests.request("GET", "http://" + request.args["host"] + "/", timeout=5).text


@app.route("/user")
def user():
    uid = request.args["id"]
    # Fixed scheme and host: the value only reaches the path.
    # ok: python-ssrf
    return requests.get(f"https://api.example.com/users/{uid}", timeout=5).text


@app.route("/search")
def search():
    # ok: python-ssrf
    return requests.get("https://api.example.com/search?q=" + request.args["q"], timeout=5).text


@app.route("/base")
def base():
    # ok: python-ssrf
    return requests.get(f"{API_BASE}/items/{request.args['id']}", timeout=5).text


@app.route("/settings")
def from_settings():
    # ok: python-ssrf
    return requests.get(settings.PAYMENT_URL + "/charge/" + request.args["id"], timeout=5).text


@app.route("/params")
def params():
    # ok: python-ssrf
    return requests.get("https://api.example.com/search", params={"q": request.args["q"]}, timeout=5).text


@app.route("/validated")
def validated():
    url = request.args["url"]
    if not is_allowed_url(url):
        return "forbidden", 403
    # ok: python-ssrf
    return requests.get(url, timeout=5).text


@app.route("/dict-get")
def dict_get():
    cache = {}
    # A dict lookup is not an HTTP request.
    # ok: python-ssrf
    return str(cache.get(request.args["url"]))


def is_allowed_url(url):
    return urlparse(url).hostname in ALLOWED_HOSTS


def ping(url):
    # ok: python-ssrf
    return requests.get(url, timeout=5).status_code


@app.route("/session-request")
def session_request():
    with requests.Session() as session:
        # ruleid: python-ssrf
        return session.request("GET", request.args["target"], timeout=5).text


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
class FetchHandler(RequestHandler):
    def get(self):
        # ruleid: python-ssrf
        return requests.get(self.get_argument("url"), timeout=5).text


async def aio_fetch(request):
    # ruleid: python-ssrf
    return requests.get(request.query["url"], timeout=5).text


class WebhookResource:
    def on_post(self, req, resp):
        # ruleid: python-ssrf
        requests.post(req.media["callback"], json={}, timeout=5)

    def on_get(self, req, resp):
        # ok: python-ssrf
        requests.get("https://api.example.com/status", params={"q": req.get_param("q")}, timeout=5)


def lambda_fetch(event, context):
    # ruleid: python-ssrf
    return urllib.request.urlopen(event["queryStringParameters"]["url"]).read()


def follow_api():
    req = requests.get("https://api.example.com/next", timeout=5)
    # A response named req is not an incoming request.
    # ok: python-ssrf
    return requests.get(req.json()["next"], timeout=5).text


@app.route("/chained-client")
def chained_client():
    target = request.args.get("url")
    # ruleid: python-ssrf
    first = httpx.Client().get(target)
    # ruleid: python-ssrf
    second = requests.Session().post(url=target, json={})
    # ok: python-ssrf
    third = httpx.Client().get("https://status.example.com/ping", params={"q": target})
    return first.text + second.text + third.text


@app.route("/host-allowlist")
def host_allowlist():
    target = request.args.get("url")
    host = urlparse(target).hostname
    if host not in ALLOWED_HOSTS:
        return "host not allowed", 400
    # ok: python-ssrf
    return requests.get(target).text


@app.route("/host-allowlist-2")
def host_allowlist_2():
    target = request.args.get("url")
    parts = urlparse(target)
    if parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS:
        return "host not allowed", 400
    # ok: python-ssrf
    return requests.get(target).text


@app.route("/scheme-only")
def scheme_only():
    target = request.args.get("url")
    parts = urlparse(target)
    # The scheme says nothing about the host.
    if parts.scheme not in ("http", "https"):
        return "bad scheme", 400
    # ruleid: python-ssrf
    return requests.get(target).text


@app.route("/prefix-check")
def prefix_check():
    target = request.json["url"]
    if not target.startswith("https://api.example.com/"):
        return "no", 400
    # ok: python-ssrf
    first = requests.get(target).text
    other = request.json["other"]
    # Without the slash after the host, "https://api.example.com.attacker.net" passes.
    if not other.startswith("https://api.example.com"):
        return "no", 400
    # ruleid: python-ssrf
    return first + requests.get(other).text


@app.route("/gateway-proxy", methods=["POST"])
def gateway_proxy():
    path = request.json.get("gateway_path")
    # The validator takes the HTTP method first and the value second.
    _validate_gateway_path(request.method, path)
    target_uri = DEPLOYMENTS_TARGET.get()
    # ok: python-ssrf
    checked = requests.request(request.method, f"{target_uri}/{path}", json={}).text
    other = request.json.get("other_path")
    # ruleid: python-ssrf
    return checked + requests.request(request.method, f"{target_uri}/{other}", json={}).text


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-ssrf
    return requests.get(value, timeout=5)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-ssrf
    return requests.get(value, timeout=5)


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


@app.route("/xf")
def xf_caller():
    v = request.args["v"]
    _xf_sink(v)
    _xf_sink_fixed_callers("https://api.example.com/status")
    # The helper returns its argument.
    # ruleid: python-ssrf
    requests.get(_xf_same(v), timeout=5)
    # The helper returns a fixed value.
    # ok: python-ssrf
    requests.get(_xf_fixed(v), timeout=5)
    # The helper converts the value to a number.
    # ok: python-ssrf
    requests.get(_xf_number(v), timeout=5)
    # The helper refuses a value outside a fixed list.
    # ok: python-ssrf
    requests.get(_xf_allowed(v), timeout=5)
    return "done"


# --- Tornado's HTTP client ---


@app.route("/tornado-fetch")
async def tornado_fetch():
    import tornado.httpclient

    client = tornado.httpclient.AsyncHTTPClient()
    # ruleid: python-ssrf
    return await client.fetch(request.args["url"])


@app.route("/tornado-request")
async def tornado_request():
    import tornado.httpclient

    # ruleid: python-ssrf
    req = tornado.httpclient.HTTPRequest(request.args["url"], method="GET")
    return await tornado.httpclient.AsyncHTTPClient().fetch(req)


@app.route("/tornado-fixed")
async def tornado_fixed():
    import tornado.httpclient

    client = tornado.httpclient.AsyncHTTPClient()
    # ok: python-ssrf
    return await client.fetch("https://status.example.com/health?probe=" + request.args["probe"])


# --- Other clients and keyword forms (pass 3 inventory) ---

import http.client

import aiohttp
import feedparser
import pycurl
import websockets
from selenium import webdriver


@app.route("/other-clients")
def other_clients():
    target = request.args["url"]
    # ruleid: python-ssrf
    urllib.request.urlopen(url=target)
    # ruleid: python-ssrf
    prepared = requests.Request("GET", target).prepare()
    # ruleid: python-ssrf
    conn = http.client.HTTPSConnection(request.args["host"])
    # ruleid: python-ssrf
    feed = feedparser.parse(target)
    curl = pycurl.Curl()
    # ruleid: python-ssrf
    curl.setopt(pycurl.URL, target)
    driver = webdriver.Chrome()
    # ruleid: python-ssrf
    driver.get(target)
    # ok: python-ssrf
    driver.get("https://status.example.com/")
    # ok: python-ssrf
    fixed = http.client.HTTPSConnection("api.example.com")
    # ok: python-ssrf
    curl.setopt(pycurl.TIMEOUT, int(request.args["t"]))
    return str(prepared) + str(conn) + str(feed) + str(fixed)


@api.get("/other-async-clients")
async def other_async_clients(url: str):
    # ruleid: python-ssrf
    async with httpx.stream("GET", url) as response:
        body = await response.aread()
    # ruleid: python-ssrf
    async with websockets.connect(url) as ws:
        await ws.send("ping")
    async with aiohttp.ClientSession() as session:
        # ruleid: python-ssrf
        async with session.ws_connect(url) as sock:
            await sock.close()
        # ok: python-ssrf
        async with session.ws_connect("wss://feed.example.com/live") as fixed_sock:
            await fixed_sock.close()
    return body


@api.get("/render-page")
async def render_page(url: str, browser):
    page = await browser.new_page()
    # ruleid: python-ssrf
    await page.goto(url)
    # ok: python-ssrf
    await page.goto("https://status.example.com/")
    return await page.content()


# --- A fixed base in the first part of an implicitly concatenated f-string ---


class DeviceApiClient:
    def __init__(self, api):
        self.api = api

    def run_app(self, bundle_id):
        return requests.post(
            # ok: python-ssrf
            (f"{self.api}/instances/1"
             f"/agent/v1/app/apps/{bundle_id}/run"),
            timeout=5)



@app.route("/device-run")
def device_run():
    client = DeviceApiClient("https://device.example.com")
    return client.run_app(request.args["bundle"]).text


@app.route("/device-host")
def device_host():
    host = request.args["host"]
    # The host itself comes from the request.
    return requests.get(
        # ruleid: python-ssrf
        (f"https://{host}/instances/1"
         f"/agent/v1/app/apps"),
        timeout=5).text


# --- pycurl with a socket callback that refuses private addresses ---


def curl_fetch(url):
    def opensocket(purpose, address):
        if is_private_address(address[3][0]):
            return pycurl.SOCKET_BAD
        return socket.socket(address[0], address[1], address[2])

    c = pycurl.Curl()
    c.setopt(pycurl.OPENSOCKETFUNCTION, opensocket)
    # ok: python-ssrf
    c.setopt(pycurl.URL, url.encode())
    c.perform()


@app.route("/hook-test")
def hook_test():
    curl_fetch(request.args["url"])
    return "sent"
