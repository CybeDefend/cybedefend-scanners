# Annotated test file for python-weak-password-hash. Deliberately vulnerable: do not run.
import hashlib
import os

import bcrypt
from django.contrib.auth.hashers import make_password


def store(user, password):
    # ruleid: python-weak-password-hash
    user.pw_hash = hashlib.md5(password.encode()).hexdigest()


def store_salted(user, password, salt):
    # ruleid: python-weak-password-hash
    user.pw_hash = hashlib.sha256((salt + password).encode()).hexdigest()


def store_form(form):
    # ruleid: python-weak-password-hash
    return hashlib.sha1(form.cleaned_data["password"].encode()).hexdigest()


def store_new(request):
    # ruleid: python-weak-password-hash
    return hashlib.new("sha512", request.POST["new_password"].encode()).hexdigest()


def derive(password, salt):
    # ruleid: python-weak-password-hash
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 1000)


def store_bcrypt(password):
    # ok: python-weak-password-hash
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())


def store_django(password):
    # ok: python-weak-password-hash
    return make_password(password)


def derive_strong(password):
    salt = os.urandom(16)
    # ok: python-weak-password-hash
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600000)


def checksum(content):
    # ok: python-weak-password-hash
    return hashlib.sha256(content).hexdigest()


def token_digest(password_reset_token):
    # A random token, not a password chosen by a user.
    # ok: python-weak-password-hash
    return hashlib.sha256(password_reset_token.encode()).hexdigest()


def label():
    # ok: python-weak-password-hash
    return hashlib.sha256(b"password field").hexdigest()
