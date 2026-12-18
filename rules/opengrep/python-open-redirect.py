# Annotated test file for python-open-redirect. Deliberately vulnerable: do not run.
from urllib.parse import urlparse
from starlette.requests import Request
import urllib.parse
import jwt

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
    return Realm.objects.get(string_id=name)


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


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
class LoginHandler(RequestHandler):
    def get(self):
        # ruleid: python-open-redirect
        self.redirect(self.get_argument("next"))

    def post(self):
        # ok: python-open-redirect
        self.redirect("/home")


def pyramid_login(request):
    from pyramid.httpexceptions import HTTPFound
    # ruleid: python-open-redirect
    return HTTPFound(location=request.params["came_from"])


async def aio_login(request):
    from aiohttp import web
    # ruleid: python-open-redirect
    raise web.HTTPFound(request.query["next"])


class LoginResource:
    def on_get(self, req, resp):
        import falcon
        # ruleid: python-open-redirect
        raise falcon.HTTPFound(req.get_param("next"))


def lambda_redirect(event, context):
    from pyramid.httpexceptions import HTTPSeeOther
    # ruleid: python-open-redirect
    return HTTPSeeOther(event["queryStringParameters"]["next"])


def pyramid_home(request):
    from pyramid.httpexceptions import HTTPFound
    # ok: python-open-redirect
    return HTTPFound(location=request.route_url("home"))


def pyramid_detail(request):
    from pyramid.httpexceptions import HTTPSeeOther
    org_id = request.matchdict["organization_id"]
    # route_path builds a path of this application; the value only fills a segment.
    # ok: python-open-redirect
    return HTTPSeeOther(request.route_path("admin.organization.detail", organization_id=org_id))


def pyramid_search(request):
    from pyramid.httpexceptions import HTTPMovedPermanently
    # ok: python-open-redirect
    return HTTPMovedPermanently(request.route_url("search", _query={"q": request.params.get("term")}))


class SearchHandler(RequestHandler):
    def get(self):
        # ok: python-open-redirect
        self.redirect(self.reverse_url("item", self.get_argument("id")))


def pyramid_same_route(request):
    from pyramid.httpexceptions import HTTPPermanentRedirect
    # The same route with the matched values: a path of this application.
    # ok: python-open-redirect
    raise HTTPPermanentRedirect(request.matched_route.generate({**request.matchdict, "name": "canonical"}))


def pyramid_checked(request):
    from pyramid.httpexceptions import HTTPSeeOther
    redirect_to = request.POST.get("next")
    if not redirect_to or not is_safe_url(url=redirect_to, host=request.host):
        redirect_to = request.route_path("home")
    # ok: python-open-redirect
    return HTTPSeeOther(redirect_to)



@app.route("/parsed-allowlist")
def parsed_allowlist():
    target = request.args.get("next", "")
    parts = urlparse(target)
    if parts.netloc not in ["shop.example.com"] or parts.scheme != "https":
        return "Invalid URL.", 400
    # ok: python-open-redirect
    return redirect(target)


@app.route("/parsed-same-host")
def parsed_same_host():
    target = request.args.get("next", "")
    if urlparse(target).netloc != "":
        target = "/"
    # ok: python-open-redirect
    return redirect(target)


@app.route("/parsed-only-scheme")
def parsed_only_scheme():
    target = request.args.get("next", "")
    parts = urlparse(target)
    # The scheme alone says nothing about the destination host.
    if parts.scheme != "https":
        return "Invalid URL.", 400
    # ruleid: python-open-redirect
    return redirect(target)


@app.route("/oauth/done")
def oauth_done():
    connection = request.args.get("connection_id")
    # ok: python-open-redirect
    first = redirect(f"{app_config.CONSOLE_WEB_URL}/oauth-callback?connection_id={connection}")
    # ok: python-open-redirect
    second = redirect(f"{oauth_manager.redirect_url}?done=1&account={connection}")
    # ok: python-open-redirect
    third = redirect(SITE_URL + "/oauth-callback?connection_id=" + connection)
    # ok: python-open-redirect
    return redirect(app_config.CONSOLE_WEB_URL + "/oauth-callback?connection_id=" + connection)


@app.route("/oauth/back")
def oauth_back():
    target = request.args.get("return_to")
    # The request value is the base itself.
    # ruleid: python-open-redirect
    first = redirect(f"{target}?done=1")
    # ruleid: python-open-redirect
    return redirect(f"{request.args['return_to']}/done")


def switch_user(request):
    target = request.GET.get("redirect")
    if target is None or not url_has_allowed_host_and_scheme(
        url=target, allowed_hosts={request.get_host()}, require_https=request.is_secure()
    ):
        return HttpResponseRedirect("/")
    # ok: python-open-redirect
    return HttpResponseRedirect(target)


def weak_prefix_check(request):
    target = request.GET.get("next", "/")
    # "//host" also starts with a slash.
    if not target.startswith("/"):
        target = "/"
    # todoruleid: python-open-redirect
    return HttpResponseRedirect(target)


@app.route("/after-login")
def after_login():
    target = get_next_url(request)
    for key in request.args:
        if key != "next":
            # Only query parameters are added to the checked URL.
            target += f"&{key}={request.args[key]}"
    # ok: python-open-redirect
    return redirect(target)


@app.route("/fallback")
def fallback():
    target = request.args.get("next")
    # ruleid: python-open-redirect
    return redirect(target or "/")


def saved_query(request):
    query = request.GET.get("q", "")
    # ok: python-open-redirect
    first = HttpResponseRedirect("%s?saved_query=%s" % (reverse("ticket_list"), query))
    # ok: python-open-redirect
    second = HttpResponseRedirect("{}?saved_query={}".format(reverse("ticket_list"), query))
    # ruleid: python-open-redirect
    return HttpResponseRedirect("%s?saved_query=%s" % (query, reverse("ticket_list")))


@api.get("/oauth/landing")
def oauth_landing(request: Request):
    target = request.query_params.get("_target_url", "/")
    parsed = urllib.parse.urlparse(target)
    path_only = parsed.path or "/"
    if parsed.query:
        path_only += "?" + parsed.query
    # ok: python-open-redirect
    return RedirectResponse(path_only)


@app.route("/oauth/authorized")
def oauth_authorized():
    # A signed OAuth state still carries the "next" value the visitor chose
    # when the login started: the signature does not make it a safe target.
    state = jwt.decode(request.args["state"], app.config["SECRET_KEY"], algorithms=["HS256"])
    # ruleid: python-open-redirect
    return redirect(state["next"][0])


@app.route("/logs/<task_id>")
def external_log(task_id):
    link = log_handler.get_external_log_url(task_id, request.args.get("try_number"))
    # ok: python-open-redirect
    first = redirect(link)
    # ok: python-open-redirect
    second = redirect(app_settings.STATIC_URL + "files/" + request.args.get("name"))
    # A getter that hands back the request parameter.
    # ruleid: python-open-redirect
    return redirect(helper.get_callback_url(request.args.get("callback")))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-open-redirect
    return redirect(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-open-redirect
    return redirect(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "/home"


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
    _xf_sink_fixed_callers("/home")
    # The helper returns its argument.
    # ruleid: python-open-redirect
    redirect(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-open-redirect
    redirect(_xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-open-redirect
    redirect(_xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-open-redirect
    redirect(_xf_allowed(v))
    return "done"


def get_redirect_location(target, endpoint):
    adapter = app.url_map.bind("www.example.com")
    if not target or not adapter.allowed_methods(target):
        target = url_for(endpoint)
    return target


@app.route("/xf/deleted", methods=["POST"])
def xf_after_delete():
    # The helper keeps the target only when it is a route of the application.
    # ok: python-open-redirect
    return redirect(get_redirect_location(request.form.get("next"), "index"))


# --- The target is parsed and its host checked under another name ---


@app.route("/oauth-authorized")
def oauth_state_next():
    state = jwt.decode(request.args["state"], "k", algorithms=["HS256"])
    try:
        next_url = state["next"][0] or url_for("index")
    except (KeyError, IndexError):
        next_url = url_for("index")
    # ruleid: python-open-redirect
    return redirect(next_url)


@app.route("/oauth-authorized-checked")
def oauth_state_next_checked():
    state = jwt.decode(request.args["state"], "k", algorithms=["HS256"])
    next_url = url_for("index")
    if "next" in state and len(state["next"]) > 0:
        parsed_uri = urlparse(state["next"][0])
        if parsed_uri.netloc != request.host:
            app.logger.warning("Got an invalid next URL: %s", parsed_uri.netloc)
        else:
            next_url = state["next"][0]
    # ok: python-open-redirect
    return redirect(next_url)


@app.route("/back")
def parsed_then_copied():
    target = request.args.get("next")
    parsed = urlparse(target)
    if parsed.netloc and parsed.netloc != request.host:
        target = "/"
    destination = target
    # ok: python-open-redirect
    return redirect(destination)


# Parsing the value without looking at its host checks nothing.
@app.route("/back-unchecked")
def parsed_not_checked():
    target = request.args.get("next")
    parsed = urlparse(target)
    app.logger.info("redirecting to %s", parsed.path)
    destination = target
    # ruleid: python-open-redirect
    return redirect(destination)


# --- Django class-based views: the framework redirects to what the hook returns ---

from django.urls import reverse
from django.views.generic import FormView
from django.views.generic.base import RedirectView
from django.utils.http import url_has_allowed_host_and_scheme


class ConfirmView(RedirectView):
    def get_redirect_url(self, *args, **kwargs):
        # ruleid: python-open-redirect
        self.url = self.request.GET.get("next", reverse("index"))
        return super().get_redirect_url(*args, **kwargs)


class ConfirmFixedView(RedirectView):
    def get_redirect_url(self, *args, **kwargs):
        # ok: python-open-redirect
        self.url = reverse("index")
        return super().get_redirect_url(*args, **kwargs)


class ProfileForm(FormView):
    def get_success_url(self):
        # ruleid: python-open-redirect
        return self.request.POST.get("next")


class ProfileCheckedForm(FormView):
    def get_success_url(self):
        target = self.request.POST.get("next", "")
        if url_has_allowed_host_and_scheme(target, allowed_hosts={self.request.get_host()}):
            # ok: python-open-redirect
            return target
        # ok: python-open-redirect
        return reverse("profile")


class ProfileTitleForm(FormView):
    def get_form_title(self):
        # Not a redirect hook.
        # ok: python-open-redirect
        return self.request.GET.get("title")


class ConfirmSlashView(RedirectView):
    def get_redirect_url(self, *args, **kwargs):
        # A leading "/" is not enough: "//evil.example" is another host.
        # ruleid: python-open-redirect
        self.url = self.request.GET.get("next", reverse("index"))
        if not self.url.startswith("/"):
            self.url = reverse("index")
        return super().get_redirect_url(*args, **kwargs)
