# Annotated test file for python-django-mass-assignment. Deliberately vulnerable: do not run.
import json

from django.http import JsonResponse
from rest_framework.decorators import api_view
from rest_framework.response import Response

from .forms import ProfileForm
from .models import Order, Profile


def create_profile(request):
    # ruleid: python-django-mass-assignment
    profile = Profile.objects.create(**request.POST.dict())
    return JsonResponse({"id": profile.id})


def search_orders(request):
    filters = request.GET.dict()
    # ruleid: python-django-mass-assignment
    orders = Order.objects.filter(**filters)
    return JsonResponse({"n": orders.count()})


@api_view(["PATCH"])
def update_profile(request, pk):
    # ruleid: python-django-mass-assignment
    Profile.objects.filter(pk=pk).update(**request.data)
    return Response(status=204)


def json_create(request):
    data = json.loads(request.body)
    # ruleid: python-django-mass-assignment
    Order.objects.create(owner=request.user, **data)
    return JsonResponse({})


def upsert(request):
    # ruleid: python-django-mass-assignment
    Profile.objects.update_or_create(user=request.user, defaults=request.POST.dict())
    return JsonResponse({})


def create_profile_named(request):
    # ok: python-django-mass-assignment
    profile = Profile.objects.create(name=request.POST["name"], bio=request.POST.get("bio", ""))
    return JsonResponse({"id": profile.id})


def search_constant_keys(request):
    # The keys are fixed by the code; only the values come from the request.
    # ok: python-django-mass-assignment
    orders = Order.objects.filter(**{"status": request.GET["status"]})
    return JsonResponse({"n": orders.count()})


def create_with_form(request):
    form = ProfileForm(request.POST)
    if form.is_valid():
        # ok: python-django-mass-assignment
        Profile.objects.create(**form.cleaned_data)
    return JsonResponse({})


def create_with_serializer(request, serializer_class):
    serializer = serializer_class(data=request.data)
    serializer.is_valid(raise_exception=True)
    # ok: python-django-mass-assignment
    Order.objects.create(**serializer.validated_data)
    return JsonResponse({})


def import_rows(rows):
    for row in rows:
        # ok: python-django-mass-assignment
        Order.objects.create(**row)


def build_context(request):
    context = {}
    # A plain dict is not an ORM query.
    # ok: python-django-mass-assignment
    context.update(**request.GET.dict())
    return context


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-django-mass-assignment
    return Profile.objects.create(**value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-django-mass-assignment
    return Profile.objects.create(**value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return {"name": "fixed"}


def xf_caller(request):
    v = request.POST.dict()
    _xf_sink(v)
    _xf_sink_fixed_callers({"name": "fixed"})
    # The helper returns its argument.
    # ruleid: python-django-mass-assignment
    Profile.objects.create(**_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-django-mass-assignment
    Profile.objects.create(**_xf_fixed(v))
    return "done"
