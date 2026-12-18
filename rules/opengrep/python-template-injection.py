# Annotated test file for python-template-injection. Deliberately vulnerable: do not run.
import jinja2
from django.http import HttpResponse
from django.template import Context, Template
from fastapi import FastAPI
from flask import Flask, render_template, render_template_string, request
from jinja2 import Environment
from jinja2.sandbox import SandboxedEnvironment
from mako.template import Template as MakoTemplate

app = Flask(__name__)
api = FastAPI()
env = Environment()


@app.route("/hello")
def hello():
    name = request.args.get("name", "world")
    # ruleid: python-template-injection
    return render_template_string("<h1>Hello " + name + "</h1>")


@app.route("/page")
def page():
    tpl = request.form["template"]
    # ruleid: python-template-injection
    return jinja2.Template(tpl).render()


@app.route("/greet")
def greet():
    # ruleid: python-template-injection
    return env.from_string(f"Hi {request.args['n']}").render()


def django_view(request):
    # ruleid: python-template-injection
    t = Template("<p>" + request.GET["msg"] + "</p>")
    return HttpResponse(t.render(Context({})))


@api.post("/render")
async def render(body: str):
    # ruleid: python-template-injection
    return {"html": MakoTemplate(body).render()}


@app.route("/hello-safe")
def hello_safe():
    # ok: python-template-injection
    return render_template_string("<h1>Hello {{ name }}</h1>", name=request.args.get("name"))


@app.route("/file")
def from_file():
    # ok: python-template-injection
    return render_template("hello.html", name=request.args["name"])


@app.route("/sandbox")
def sandboxed():
    sandbox = SandboxedEnvironment()
    # ok: python-template-injection
    return sandbox.from_string(request.args["tpl"]).render()


@app.route("/count")
def count():
    n = int(request.args["n"])
    # ok: python-template-injection
    return render_template_string("<p>%d items</p>" % n)


def render_email(template_source, context):
    # The template comes from the application's own files.
    # ok: python-template-injection
    return jinja2.Template(template_source).render(**context)


@app.errorhandler(404)
def not_found(error):
    page = """<html><body><h1>Not found</h1><h3>%s</h3></body></html>""" % request.url
    # ruleid: python-template-injection
    return render_template_string(page), 404


@app.route("/where")
def where():
    # ruleid: python-template-injection
    return render_template_string("<p>You are at " + request.full_path + "</p>")


@app.route("/where-safe")
def where_safe():
    # The path is passed as a template variable: it is data, not template source.
    # ok: python-template-injection
    return render_template_string("<p>You are at {{ where }}</p>", where=request.path)


@app.route("/more-templates")
def more_templates():
    source = request.args.get("tpl", "")
    # ruleid: python-template-injection
    first = jinja2.Environment().from_string("Hello " + source).render()
    # ok: python-template-injection
    second = SandboxedEnvironment().from_string(source).render()
    cut = source[:200]
    # ruleid: python-template-injection
    third = render_template_string(cut)
    return first + second + third


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-template-injection
    return render_template_string("<h1>Hello " + value + "</h1>")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-template-injection
    return render_template_string("<h1>Hello " + value + "</h1>")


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
    # ruleid: python-template-injection
    render_template_string("<h1>Hello " + _xf_same(v) + "</h1>")
    # The helper returns a fixed value.
    # ok: python-template-injection
    render_template_string("<h1>Hello " + _xf_fixed(v) + "</h1>")
    # The helper converts the value to a number.
    # ok: python-template-injection
    render_template_string("<h1>Hello " + _xf_number(v) + "</h1>")
    # The helper refuses a value outside a fixed list.
    # ok: python-template-injection
    render_template_string("<h1>Hello " + _xf_allowed(v) + "</h1>")
    return "done"


# --- Other engines and keyword forms (pass 3 inventory) ---

import bottle
from genshi.template import MarkupTemplate


@app.route("/engines")
def other_engines():
    source = request.args["tpl"]
    # ruleid: python-template-injection
    a = render_template_string(source=source)
    # ruleid: python-template-injection
    b = MakoTemplate(text=source).render()
    # ruleid: python-template-injection
    c = bottle.template(source, name="x")
    # ruleid: python-template-injection
    d = MarkupTemplate(source).generate().render()
    # ruleid: python-template-injection
    e = Environment().compile_expression(source)()
    # ok: python-template-injection
    f = bottle.template("hello {{name}}", name=source)
    # ok: python-template-injection
    g = MakoTemplate(text="hello ${name}").render(name=source)
    return a + b + c + d + str(e) + f + g
