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


@app.route("/built-page", methods=["POST"])
def built_page():
    name = request.form.get("name")
    page = "<h1>Result</h1>"
    page += f"<p>Hello {name}</p>"
    # ruleid: python-flask-xss
    return page


@app.route("/built-page-escaped", methods=["POST"])
def built_page_escaped():
    name = request.form.get("name")
    page = "<h1>Result</h1>"
    page += f"<p>Hello {escape(name)}</p>"
    # ok: python-flask-xss
    return page


@app.route("/built-constant")
def built_constant():
    token = request.args.get("t")
    page = "<h1>Result</h1>"
    page += "<p>done</p>"
    # ok: python-flask-xss
    return page


@app.route("/payload")
def payload_dict():
    # A dict is sent as JSON, not as a page.
    payload = request.get_json()
    # ok: python-flask-xss
    return payload


@app.route("/tuple-header")
def tuple_header():
    tag = request.args.get("tag", "")
    # The request value only goes into a response header.
    # ok: python-flask-xss
    resp = make_response(("stored", {"X-Tag": tag}))
    return resp


@app.route("/tuple-body")
def tuple_body():
    tag = request.args.get("tag", "")
    # ruleid: python-flask-xss
    return make_response(("<b>" + tag + "</b>", 200))


@app.errorhandler(404)
def page_not_found(error):
    # ruleid: python-flask-xss
    return "<h1>No page at %s</h1>" % request.url, 404


@app.route("/self-link")
def self_link():
    # ok: python-flask-xss
    return "<a href=\"%s\">here</a>" % escape(request.full_path)


@app.route("/oauth/close")
def oauth_close():
    tab = request.args.get("tab_id", "")
    # ok: python-flask-xss
    return make_response(render_template("oauth_close.html", tab_id=tab), 200)


@app.route("/note-in-header", methods=["POST"])
def note_in_header():
    note = request.form.get("note", "")
    page = "<p>"
    page += "The note is in a response header.</p>"
    page = make_response((page, {"X-Note": note}))
    # ok: python-flask-xss
    return page


@app.route("/fixed/route")
def fixed_route():
    # On a route without variable parts the path is a constant.
    # ok: python-flask-xss
    return "<p>You are at %s</p>" % request.path


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---
from flask import make_response


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-flask-xss
    return make_response("<h1>Hello " + value + "</h1>")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-flask-xss
    return make_response("<h1>Hello " + value + "</h1>")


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
    # ruleid: python-flask-xss
    make_response("<h1>Hello " + _xf_same(v) + "</h1>")
    # The helper returns a fixed value.
    # ok: python-flask-xss
    make_response("<h1>Hello " + _xf_fixed(v) + "</h1>")
    # The helper converts the value to a number.
    # ok: python-flask-xss
    make_response("<h1>Hello " + _xf_number(v) + "</h1>")
    # The helper refuses a value outside a fixed list.
    # ok: python-flask-xss
    make_response("<h1>Hello " + _xf_allowed(v) + "</h1>")
    return "done"
