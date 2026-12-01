# Annotated test file for python-open-redirect. Deliberately vulnerable: do not run.
from django.http import HttpResponseRedirect
from django.shortcuts import redirect as dj_redirect
from django.urls import reverse
from django.utils.http import url_has_allowed_host_and_scheme
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from flask import Flask, redirect, request, url_for

app = Flask(__name__)
api = FastAPI()


@app.route("/login")
def login():
    next_url = request.args.get("next", "/")
    # ruleid: python-open-redirect
    return redirect(next_url)


@app.route("/go")
def go():
    # ruleid: python-open-redirect
    return redirect(request.form["target"], code=302)


@app.route("/slash")
def slash():
    # "/" + "/evil.example" is the protocol-relative URL //evil.example.
    # ruleid: python-open-redirect
    return redirect("/" + request.args["path"])


def django_login(request):
    # ruleid: python-open-redirect
    return HttpResponseRedirect(request.GET["next"])


def django_shortcut(request):
    # ruleid: python-open-redirect
    return dj_redirect(request.POST.get("return_to"))


@api.get("/out")
async def out(url: str):
    # ruleid: python-open-redirect
    return RedirectResponse(url)


@app.route("/login-safe")
def login_safe():
    # ok: python-open-redirect
    return redirect(url_for("index"))


@app.route("/tab")
def tab():
    # The value only reaches the query string of a local path.
    # ok: python-open-redirect
    return redirect("/dashboard?tab=" + request.args["tab"])


@app.route("/item")
def item():
    # ok: python-open-redirect
    return redirect(f"/items/{request.args['id']}")



def django_validated(request):
    next_url = request.GET.get("next", "/")
    if not url_has_allowed_host_and_scheme(next_url, allowed_hosts={request.get_host()}):
        next_url = "/"
    # ok: python-open-redirect
    return HttpResponseRedirect(next_url)


def django_reverse(request):
    # ok: python-open-redirect
    return HttpResponseRedirect(reverse("profile", args=[request.GET["user"]]))


@app.route("/home")
def home():
    # ok: python-open-redirect
    return redirect("https://www.example.com/")


def get_next_path(unsafe):
    return unsafe if unsafe.startswith("/") and not unsafe.startswith("//") else "/"


@app.route("/login-helper")
def login_helper():
    # The target goes through a validating helper first.
    next_path = get_next_path(request.args.get("next", "/"))
    # ok: python-open-redirect
    return redirect(next_path)


@app.route("/login-helper-cross")
def login_helper_raw():
    next_path = request.args.get("next", "/")
    # ruleid: python-open-redirect
    return redirect(next_path or url_for("index"))


def django_and_check(request):
    redirect_url = request.POST.get("next", "/")
    if redirect_url and safe_for_redirect(redirect_url):
        # ok: python-open-redirect
        return HttpResponseRedirect(redirect_url)
    return HttpResponseRedirect("/")


def django_model_url(request, form_class):
    form = form_class(request.POST)
    obj = form.save()
    # A model's own URL is built by the application.
    # ok: python-open-redirect
    return dj_redirect(obj.get_absolute_url())


def safe_for_redirect(url):
    return url_has_allowed_host_and_scheme(url, allowed_hosts=None)


def django_realm(request):
    realm = get_realm(request.POST["new_realm"])
    # A value looked up from the database, not the request string.
    # ok: python-open-redirect
    return HttpResponseRedirect(realm.url)


def django_urljoin(request):
    from urllib.parse import urljoin
    target = urljoin("https://www.example.com/", request.GET["next"])
    # urljoin keeps an absolute URL given as the second argument.
    # ruleid: python-open-redirect
    return HttpResponseRedirect(target)


def get_realm(name):
    return name


@app.route("/login-reread")
def login_reread():
    if request.args.get("next") and is_safe_url(request.args.get("next")):
        # ok: python-open-redirect
        return redirect(request.args.get("next"))
    return redirect(url_for("index"))


def is_safe_url(target):
    return target.startswith("/") and not target.startswith("//")


class validators:
    is_safe_url = staticmethod(is_safe_url)


@app.route("/login-module-check")
def login_module_check():
    if request.args.get("next") and validators.is_safe_url(request.args.get("next")):
        # ok: python-open-redirect
        return redirect(request.args.get("next"))
    return redirect(url_for("index"))


def signed_link(request):
    from django.core import signing
    url = signing.Signer(salt="safelink").unsign(request.GET.get("url", ""))
    # Only URLs this application signed pass unsign().
    # ok: python-open-redirect
    return HttpResponseRedirect(url)


def back_to_list(request):
    data = request.POST.copy()
    # The path comes from reverse(); request data only fills the query string.
    # ok: python-open-redirect
    return dj_redirect(reverse("orders") + "?" + data.urlencode())


def query_first(request):
    # ruleid: python-open-redirect
    return dj_redirect(request.GET["host"] + reverse("orders"))


def aliased_concat(request):
    # ruleid: python-open-redirect
    return dj_redirect(request.GET["host"] + "/welcome")
