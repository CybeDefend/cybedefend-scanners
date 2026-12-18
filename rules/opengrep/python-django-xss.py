# Annotated test file for python-django-xss. Deliberately vulnerable: do not run.
import json

from django.http import HttpResponse, HttpResponseBadRequest, JsonResponse
from django.shortcuts import render
from django.utils.html import escape, format_html
from django.utils.safestring import SafeString, mark_safe


def hello(request):
    name = request.GET.get("name", "")
    # ruleid: python-django-xss
    return HttpResponse("<h1>Hello " + name + "</h1>")


def search(request):
    # ruleid: python-django-xss
    return HttpResponse(f"<p>No result for {request.GET['q']}</p>")


def bad(request):
    # ruleid: python-django-xss
    return HttpResponseBadRequest("Invalid value: %s" % request.POST["value"])


def banner(request):
    text = request.GET["banner"]
    # ruleid: python-django-xss
    return render(request, "page.html", {"banner": mark_safe(text)})


def safe_string(request):
    # ruleid: python-django-xss
    return render(request, "page.html", {"x": SafeString("<i>" + request.COOKIES["c"] + "</i>")})


def format_html_misuse(request):
    # ruleid: python-django-xss
    return HttpResponse(format_html(f"<b>{request.GET['name']}</b>"))


class ProfileView:
    def get(self, request):
        # ruleid: python-django-xss
        return HttpResponse("<p>" + self.request.GET["bio"] + "</p>", content_type="text/html")


def hello_escaped(request):
    # ok: python-django-xss
    return HttpResponse("<h1>Hello " + escape(request.GET.get("name", "")) + "</h1>")


def format_html_ok(request):
    # ok: python-django-xss
    return HttpResponse(format_html("<b>{}</b>", request.GET["name"]))


def template(request):
    # ok: python-django-xss
    return render(request, "search.html", {"q": request.GET["q"]})


def json_response(request):
    # ok: python-django-xss
    return JsonResponse({"q": request.GET["q"]})


def plain_text(request):
    # ok: python-django-xss
    return HttpResponse(request.GET["q"], content_type="text/plain")


def json_dump(request):
    # ok: python-django-xss
    return HttpResponse(json.dumps({"q": request.GET["q"]}), content_type="application/json")


def count(request):
    n = int(request.GET["n"])
    # ok: python-django-xss
    return HttpResponse(f"<p>{n} results</p>")


def constant_markup():
    # ok: python-django-xss
    return mark_safe("<br>")


def sanitized(request):
    # ok: python-django-xss
    return HttpResponse(sanitize_html(request.POST["text"]))


def sanitize_html(text):
    return escape(text)


def sort_url(request, sort):
    q = request.GET.copy()
    q["sort"] = sort
    urlencoded = q.urlencode()
    # URL encoding turns <, >, quotes and & into %XX escapes.
    # ok: python-django-xss
    return mark_safe("?" + urlencoded)


def share_link(request):
    from urllib.parse import quote, urlencode
    # ok: python-django-xss
    return mark_safe('<a href="/share?' + urlencode({"q": request.GET["q"]}) + '">share</a>')


def quoted_path(request):
    from urllib.parse import quote
    # ok: python-django-xss
    return HttpResponse('<a href="/files/' + quote(request.GET["name"]) + '">file</a>')


def conditional(request):
    from django.utils.html import conditional_escape
    # ok: python-django-xss
    return HttpResponse("<p>" + conditional_escape(request.GET["bio"]) + "</p>")


def json_island(request):
    from django.utils.html import json_script
    # ok: python-django-xss
    return HttpResponse(json_script({"q": request.GET["q"]}, "data"))


def unencoded_query(request):
    q = request.GET.get("next", "")
    # ruleid: python-django-xss
    return mark_safe("?" + q)


RENDERERS = {"classic": object()}


def mail_preview(request, body):
    if request.GET.get("renderer") in RENDERERS:
        renderer = RENDERERS[request.GET.get("renderer")]
        html = renderer.render(body)
        # The key only picks one of the application's renderers.
        # ok: python-django-xss
        return HttpResponse(html, content_type="text/html")
    return HttpResponse("")


def replay(request, ApiCall):
    call, created = ApiCall.objects.select_for_update().get_or_create(key=request.headers.get("X-Key", ""))
    # A stored row, not the request.
    # ok: python-django-xss
    return HttpResponse(content=call.response_body)


def more_responses(request):
    term = request.GET.get("q", "")
    # ok: python-django-xss
    first = HttpResponse(term, content_type="text/plain")
    # ok: python-django-xss
    second = HttpResponse(json.dumps({"q": term}), content_type="application/json")
    # ok: python-django-xss
    third = format_html("<b>{}</b>", term)
    cut = term[:80]
    # ruleid: python-django-xss
    fourth = HttpResponse("<b>" + cut + "</b>")
    return first, second, third, fourth


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-django-xss
    return HttpResponse("<h1>Hello " + value + "</h1>")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-django-xss
    return HttpResponse("<h1>Hello " + value + "</h1>")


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


def xf_caller(request):
    v = request.GET["v"]
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-django-xss
    HttpResponse("<h1>Hello " + _xf_same(v) + "</h1>")
    # The helper returns a fixed value.
    # ok: python-django-xss
    HttpResponse("<h1>Hello " + _xf_fixed(v) + "</h1>")
    # The helper converts the value to a number.
    # ok: python-django-xss
    HttpResponse("<h1>Hello " + _xf_number(v) + "</h1>")
    # The helper refuses a value outside a fixed list.
    # ok: python-django-xss
    HttpResponse("<h1>Hello " + _xf_allowed(v) + "</h1>")
    return "done"
