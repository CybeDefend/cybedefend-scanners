# Annotated test file for python-flask-xss. Deliberately vulnerable: do not run.
import html

import flask
from flask import Flask, Response, jsonify, make_response, render_template, request
from markupsafe import Markup, escape

app = Flask(__name__)


@app.route("/hello")
def hello():
    name = request.args.get("name", "")
    # ruleid: python-flask-xss
    return "<h1>Hello " + name + "</h1>"


@app.route("/search")
def search():
    q = request.args["q"]
    # ruleid: python-flask-xss
    return f"<p>No result for {q}</p>"


@app.route("/echo")
def echo():
    # ruleid: python-flask-xss
    return request.args.get("msg")


@app.route("/fmt")
def fmt():
    # ruleid: python-flask-xss
    return "<div>%s</div>" % request.form["comment"]


@app.route("/user/<username>")
def profile(username):
    # ruleid: python-flask-xss
    return "<h2>{}</h2>".format(username)


@app.route("/resp")
def resp():
    body = "<b>" + request.cookies.get("theme", "") + "</b>"
    # ruleid: python-flask-xss
    return make_response(body)


@app.route("/raw")
def raw():
    # ruleid: python-flask-xss
    return Response(request.args["html"], mimetype="text/html")


@app.route("/markup")
def markup():
    # ruleid: python-flask-xss
    return render_template("page.html", banner=Markup(request.args["banner"]))


@app.route("/escaped")
def escaped():
    # ok: python-flask-xss
    return "<h1>Hello " + escape(request.args.get("name", "")) + "</h1>"


@app.route("/html-escape")
def html_escaped():
    # ok: python-flask-xss
    return f"<p>No result for {html.escape(request.args['q'])}</p>"


@app.route("/template")
def template():
    # ok: python-flask-xss
    return render_template("search.html", q=request.args["q"])


@app.route("/api")
def api():
    # ok: python-flask-xss
    return jsonify(q=request.args["q"])


@app.route("/plain")
def plain():
    # ok: python-flask-xss
    return Response(request.args["text"], mimetype="text/plain")


@app.route("/markup-format")
def markup_format():
    # Markup.format escapes its arguments.
    # ok: python-flask-xss
    return Markup("<b>{}</b>").format(request.args["name"])


@app.route("/count")
def count():
    n = int(request.args["n"])
    # ok: python-flask-xss
    return f"<p>{n} items</p>"


@app.route("/dict")
def as_dict():
    # A dict is sent as JSON.
    # ok: python-flask-xss
    return {"q": request.args["q"]}


def build_banner(text):
    # Not a view: the string is not sent by this function.
    # ok: python-flask-xss
    return "<b>" + text + "</b>"


@app.route("/debug-headers")
def debug_headers():
    body = ""
    for k, v in request.headers.items():
        body += f"{k}: {v}\n"
    # The response is sent as text/plain below.
    # ok: python-flask-xss
    r = make_response(body)
    r.mimetype = "text/plain"
    return r
