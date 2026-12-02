# Annotated test file for python-django-insecure-settings. Deliberately vulnerable: do not run.
import os

SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]

# ruleid: python-django-insecure-settings
DEBUG = True

# ruleid: python-django-insecure-settings
ALLOWED_HOSTS = ["example.com", "*"]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
]

# ok: python-django-insecure-settings
TEMPLATE_DEBUG = True

# ok: python-django-insecure-settings
CORS_ALLOWED_ORIGINS = ["*"]

# ruleid: python-django-insecure-settings
ALLOWED_HOSTS = ("*",)


def configure():
    # A local variable in a function is not the setting.
    # ok: python-django-insecure-settings
    allowed = ["*"]
    return allowed
