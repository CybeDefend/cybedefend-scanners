# Annotated test file for python-django-sql-injection. Deliberately vulnerable: do not run.
from django.db.models import F, Q
from django.db.models.expressions import RawSQL
from django.http import JsonResponse

from .models import Order, User


def search(request):
    name = request.GET["name"]
    # ruleid: python-django-sql-injection
    users = User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % name)
    return JsonResponse({"n": len(list(users))})


def search_fstring(request):
    # ruleid: python-django-sql-injection
    users = User.objects.raw(f"SELECT * FROM app_user WHERE email = '{request.POST['email']}'")
    return JsonResponse({"n": len(list(users))})


def by_where(request):
    clause = "status = '" + request.GET.get("status") + "'"
    # ruleid: python-django-sql-injection
    orders = Order.objects.filter(owner=request.user).extra(where=[clause])
    return JsonResponse({"n": orders.count()})


def by_select(request):
    # ruleid: python-django-sql-injection
    orders = Order.objects.extra(select={"x": "price * %s" % request.GET["factor"]})
    return JsonResponse({"n": orders.count()})


def annotate(request):
    expr = "LOWER(%s)" % request.GET["column"]
    # ruleid: python-django-sql-injection
    orders = Order.objects.annotate(v=RawSQL(expr, []))
    return JsonResponse({"n": orders.count()})


def order(request):
    # ruleid: python-django-sql-injection
    qs = Order.objects.extra(order_by=[request.GET["sort"]])
    return JsonResponse({"n": qs.count()})


def search_bound(request):
    # ok: python-django-sql-injection
    users = User.objects.raw("SELECT * FROM app_user WHERE name = %s", [request.GET["name"]])
    return JsonResponse({"n": len(list(users))})


def annotate_bound(request):
    # ok: python-django-sql-injection
    orders = Order.objects.annotate(v=RawSQL("price * %s", [request.GET["factor"]]))
    return JsonResponse({"n": orders.count()})


def where_bound(request):
    # ok: python-django-sql-injection
    orders = Order.objects.extra(where=["status = %s"], params=[request.GET["status"]])
    return JsonResponse({"n": orders.count()})


def orm_lookups(request):
    # ok: python-django-sql-injection
    orders = Order.objects.filter(Q(status=request.GET["status"]) | Q(total__gt=F("paid")))
    return JsonResponse({"n": orders.count()})


def limit(request):
    n = int(request.GET["n"])
    # ok: python-django-sql-injection
    users = User.objects.raw("SELECT * FROM app_user LIMIT %d" % n)
    return JsonResponse({"n": len(list(users))})


def constant_raw():
    # ok: python-django-sql-injection
    return User.objects.raw("SELECT * FROM app_user WHERE is_active")


def more_raw(request):
    term = request.GET.get("q", "")
    # ok: python-django-sql-injection
    bound = User.objects.raw("SELECT * FROM app_user WHERE name = %s", [term])
    # ruleid: python-django-sql-injection
    spliced = User.objects.extra(where=["name = '%s'" % term])
    cut = term[:30]
    # ruleid: python-django-sql-injection
    sliced = User.objects.raw("SELECT * FROM app_user WHERE name = '" + cut + "'")
    # The ORM binds lookup values.
    # ok: python-django-sql-injection
    filtered = User.objects.filter(name=term)
    return JsonResponse({"n": len(list(bound)) + len(list(spliced)) + len(list(sliced)) + filtered.count()})


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-django-sql-injection
    return User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-django-sql-injection
    return User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % value)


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
    # ruleid: python-django-sql-injection
    User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % _xf_same(v))
    # The helper returns a fixed value.
    # ok: python-django-sql-injection
    User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % _xf_fixed(v))
    # The helper converts the value to a number.
    # ok: python-django-sql-injection
    User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % _xf_number(v))
    # The helper refuses a value outside a fixed list.
    # ok: python-django-sql-injection
    User.objects.raw("SELECT * FROM app_user WHERE name = '%s'" % _xf_allowed(v))
    return "done"
