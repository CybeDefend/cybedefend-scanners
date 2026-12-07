# Annotated test file for python-xss-html-response. Deliberately vulnerable: do not run.
import html
import json

import tornado.escape
import tornado.web
from aiohttp import web
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, Response as FastResponse
from pyramid.response import Response
from pyramid.view import view_config
from sanic import response as sanic_response
from starlette.requests import Request

api = FastAPI()
routes = web.RouteTableDef()


class HelloHandler(tornado.web.RequestHandler):
    def get(self):
        name = self.get_argument("name")
        # ruleid: python-xss-html-response
        self.write(f"<h1>Hello {name}</h1>")

    def post(self):
        # ruleid: python-xss-html-response
        self.finish("<p>" + self.get_body_argument("comment") + "</p>")

    def put(self):
        name = self.get_argument("name")
        # ok: python-xss-html-response
        self.write("<h1>Hello %s</h1>" % tornado.escape.xhtml_escape(name))

    def patch(self):
        data = json.loads(self.request.body)
        # A dict is written as JSON by Tornado.
        # ok: python-xss-html-response
        self.write({"name": data["name"]})

    def delete(self):
        self.set_header("Content-Type", "text/plain")
        # ok: python-xss-html-response
        self.write("deleted " + self.get_argument("id"))


class ItemHandler(tornado.web.RequestHandler):
    def get(self, slug):
        # The path argument of a Tornado handler comes from the URL.
        # ruleid: python-xss-html-response
        self.write("<h2>{}</h2>".format(slug))


@view_config(route_name="greet")
def greet(request):
    # ruleid: python-xss-html-response
    return Response("<b>" + request.params["who"] + "</b>")


@view_config(route_name="page")
def page(request):
    title = request.matchdict["title"]
    # ruleid: python-xss-html-response
    return Response(body=f"<title>{title}</title>".encode(), content_type="text/html")


@view_config(route_name="plain")
def plain(request):
    # ok: python-xss-html-response
    return Response(request.params["who"], content_type="text/plain")


@view_config(route_name="escaped")
def escaped(request):
    # ok: python-xss-html-response
    return Response("<b>" + html.escape(request.params["who"]) + "</b>")


@routes.get("/hello/{name}")
async def aio_hello(request):
    name = request.match_info["name"]
    # ruleid: python-xss-html-response
    return web.Response(text=f"<p>{name}</p>", content_type="text/html")


@routes.get("/search")
async def aio_search(request):
    # ok: python-xss-html-response
    return web.Response(text="results for " + request.query.get("q", ""))


@routes.post("/comment")
async def aio_comment(request):
    form = await request.post()
    # ruleid: python-xss-html-response
    return web.Response(content_type="text/html", text="<div>" + form["body"] + "</div>")


@api.get("/welcome")
async def welcome(request: Request):
    who = request.query_params.get("who", "")
    # ruleid: python-xss-html-response
    return HTMLResponse(f"<p>Welcome {who}</p>")


@api.get("/raw")
async def raw(request: Request):
    # ruleid: python-xss-html-response
    return FastResponse(content=request.query_params["x"], media_type="text/html")


@api.get("/csv")
async def csv(request: Request):
    # ok: python-xss-html-response
    return FastResponse(content=request.query_params["x"], media_type="text/csv")


async def sanic_view(request):
    # ruleid: python-xss-html-response
    return sanic_response.html("<i>" + request.args.get("q") + "</i>")


@api.get("/static")
async def static_page():
    # ok: python-xss-html-response
    return HTMLResponse("<p>Static</p>")
