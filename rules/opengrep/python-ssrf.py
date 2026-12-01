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
