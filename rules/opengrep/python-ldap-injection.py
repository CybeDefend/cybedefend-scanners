# Annotated test file for python-ldap-injection. Deliberately vulnerable: do not run.
import re

import ldap
import ldap3
from fastapi import FastAPI
from flask import Flask, request
from ldap.filter import escape_filter_chars, filter_format
from ldap3.utils.conv import escape_filter_chars as escape3

app = Flask(__name__)
api = FastAPI()
BASE_DN = "ou=people,dc=example,dc=com"


@app.route("/user")
def find_user():
    uid = request.args["uid"]
    l = ldap.initialize("ldap://ldap.example.com")
    # ruleid: python-ldap-injection
    return str(l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + uid + ")"))


@app.route("/login", methods=["POST"])
def login():
    l = ldap.initialize("ldap://ldap.example.com")
    flt = f"(&(uid={request.form['user']})(objectClass=person))"
    # ruleid: python-ldap-injection
    return str(l.search_ext_s(BASE_DN, ldap.SCOPE_SUBTREE, flt))


def django_view(request):
    conn = ldap3.Connection(ldap3.Server("ldap.example.com"), auto_bind=True)
    # ruleid: python-ldap-injection
    conn.search(BASE_DN, "(mail=%s)" % request.GET["mail"], attributes=["cn"])
    return conn.entries


@api.get("/members")
async def members(group: str):
    conn = ldap3.Connection(ldap3.Server("ldap.example.com"), auto_bind=True)
    # ruleid: python-ldap-injection
    conn.search(search_base=BASE_DN, search_filter=f"(memberOf=cn={group})")
    return conn.entries


@app.route("/user-safe")
def find_user_safe():
    uid = escape_filter_chars(request.args["uid"])
    l = ldap.initialize("ldap://ldap.example.com")
    # ok: python-ldap-injection
    return str(l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + uid + ")"))


@app.route("/user-format")
def find_user_format():
    l = ldap.initialize("ldap://ldap.example.com")
    # ok: python-ldap-injection
    return str(l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, filter_format("(uid=%s)", [request.args["uid"]])))


@app.route("/user-ldap3")
def find_user_ldap3():
    conn = ldap3.Connection(ldap3.Server("ldap.example.com"), auto_bind=True)
    # ok: python-ldap-injection
    conn.search(BASE_DN, "(uid=%s)" % escape3(request.args["uid"]))
    return str(conn.entries)


@app.route("/regex")
def regex_search():
    # re.search(pattern, text) is not an LDAP search.
    # ok: python-ldap-injection
    return str(re.search(r"^\w+$", request.args["uid"]))


@app.route("/ldap3-any-name")
def ldap3_any_name():
    user = request.args["user"]
    link = ldap3.Connection(server, auto_bind=True)
    # ruleid: python-ldap-injection
    link.search("dc=example,dc=org", f"(cn={user})")
    # ok: python-ldap-injection
    link.search("dc=example,dc=org", "(cn=" + ldap3.utils.conv.escape_filter_chars(user) + ")")
    c3 = ldap3.Connection(server)
    # ruleid: python-ldap-injection
    c3.search("dc=example,dc=org", "(uid=%s)" % user, attributes=["mail"])
    # A text search on an unrelated object.
    # ok: python-ldap-injection
    index.search("articles", "(title=%s)" % user)
    return str(link.entries)


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    l = ldap.initialize("ldap://ldap.example.com")
    # ruleid: python-ldap-injection
    return l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + value + ")")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    l = ldap.initialize("ldap://ldap.example.com")
    # ok: python-ldap-injection
    return l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + value + ")")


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
    l = ldap.initialize("ldap://ldap.example.com")
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-ldap-injection
    l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + _xf_same(v) + ")")
    # The helper returns a fixed value.
    # ok: python-ldap-injection
    l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + _xf_fixed(v) + ")")
    # The helper converts the value to a number.
    # ok: python-ldap-injection
    l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + _xf_number(v) + ")")
    # The helper refuses a value outside a fixed list.
    # ok: python-ldap-injection
    l.search_s(BASE_DN, ldap.SCOPE_SUBTREE, "(uid=" + _xf_allowed(v) + ")")
    return "done"
