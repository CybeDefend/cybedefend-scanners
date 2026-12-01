# Annotated test file for python-cookie-security-disabled. Deliberately vulnerable: do not run.
from django.http import HttpResponse
from flask import Flask, make_response
from pyramid.authentication import AuthTktAuthenticationPolicy

app = Flask(__name__)

# ruleid: python-cookie-security-disabled
SESSION_COOKIE_SECURE = False
# ruleid: python-cookie-security-disabled
SESSION_COOKIE_HTTPONLY = False
# ruleid: python-cookie-security-disabled
app.config["SESSION_COOKIE_SECURE"] = False


@app.route("/login")
def login():
    resp = make_response("ok")
    # ruleid: python-cookie-security-disabled
    resp.set_cookie("session_token", "abc", secure=False, httponly=True)
    return resp


def django_login(request):
    response = HttpResponse("ok")
    # ruleid: python-cookie-security-disabled
    response.set_cookie("auth", "abc", httponly=False, secure=True)
    return response


# ruleid: python-cookie-security-disabled
policy = AuthTktAuthenticationPolicy("seekrit", secure=False, hashalg="sha512")

# ok: python-cookie-security-disabled
SESSION_COOKIE_SECURE = True
# ok: python-cookie-security-disabled
CSRF_COOKIE_HTTPONLY = False
# ok: python-cookie-security-disabled
app.config["SESSION_COOKIE_SECURE"] = True
# ok: python-cookie-security-disabled
app.config["TESTING"] = False


@app.route("/login-safe")
def login_safe():
    resp = make_response("ok")
    # ok: python-cookie-security-disabled
    resp.set_cookie("session_token", "abc", secure=True, httponly=True, samesite="Lax")
    return resp
