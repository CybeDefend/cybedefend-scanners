# Annotated test file for python-csrf-protection-disabled. Deliberately vulnerable: do not run.
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from flask import Flask
from flask_wtf.csrf import CSRFProtect

app = Flask(__name__)
csrf = CSRFProtect(app)

# ruleid: python-csrf-protection-disabled
app.config["WTF_CSRF_ENABLED"] = False

# ruleid: python-csrf-protection-disabled
app.config["WTF_CSRF_CHECK_DEFAULT"] = False

# ruleid: python-csrf-protection-disabled
app.config.update(WTF_CSRF_ENABLED=False, DEBUG=False)


def includeme(config):
    # ruleid: python-csrf-protection-disabled
    config.set_default_csrf_options(require_csrf=False)


# ruleid: python-csrf-protection-disabled
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

# ok: python-csrf-protection-disabled
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

# ok: python-csrf-protection-disabled
app.config["WTF_CSRF_ENABLED"] = True


def includeme_origin(config):
    # Without the origin check, a forged HTTPS request is accepted whatever its Origin or Referer.
    # ruleid: python-csrf-protection-disabled
    config.set_default_csrf_options(require_csrf=True, check_origin=False)


def includeme_safe(config):
    # ok: python-csrf-protection-disabled
    config.set_default_csrf_options(require_csrf=True)


# A single exempted endpoint (webhook, token API) is a deliberate choice.
# ok: python-csrf-protection-disabled
@csrf_exempt
def stripe_webhook(request):
    return JsonResponse({"ok": True})
