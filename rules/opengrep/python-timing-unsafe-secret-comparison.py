# Annotated test file for python-timing-unsafe-secret-comparison. Deliberately vulnerable: do not run.
import hashlib
import hmac
import inspect
import secrets

from django.conf import settings
from flask import abort, request


def github_webhook(secret, body):
    sig = request.headers.get("X-Hub-Signature-256", "")
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    # ruleid: python-timing-unsafe-secret-comparison
    if sig != expected:
        abort(401)


def stripe_like(payload, header):
    computed_signature = hmac.new(settings.STRIPE_KEY, payload, hashlib.sha256).hexdigest()
    # ruleid: python-timing-unsafe-secret-comparison
    return computed_signature == header


def inline_hmac(secret, body, provided):
    # ruleid: python-timing-unsafe-secret-comparison
    if hmac.new(secret, body, "sha256").hexdigest() != provided:
        abort(403)


def api_key_check():
    # ruleid: python-timing-unsafe-secret-comparison
    if request.headers.get("X-Api-Key") != settings.API_KEY:
        abort(401)


def reset_password(user, token):
    # ruleid: python-timing-unsafe-secret-comparison
    if user.reset_token == token:
        return True


def csrf(form, session):
    # ruleid: python-timing-unsafe-secret-comparison
    return form["csrf_token"] == session.get("csrf_token")


def password_hash_check(user, password):
    # ruleid: python-timing-unsafe-secret-comparison
    return user.password_hash == hashlib.sha256(password.encode()).hexdigest()


def slack(request_body, timestamp, signing_secret):
    basestring = f"v0:{timestamp}:{request_body}".encode()
    my_signature = "v0=" + hmac.new(signing_secret, basestring, hashlib.sha256).hexdigest()
    slack_signature = request.headers["X-Slack-Signature"]
    # ruleid: python-timing-unsafe-secret-comparison
    if my_signature != slack_signature:
        abort(400)


# --- safe shapes ---

def safe_compare(secret, body):
    sig = request.headers.get("X-Hub-Signature-256", "")
    expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
    # ok: python-timing-unsafe-secret-comparison
    if not hmac.compare_digest(sig, expected):
        abort(401)
    # ok: python-timing-unsafe-secret-comparison
    return secrets.compare_digest(request.headers.get("X-Api-Key", ""), settings.API_KEY)


def presence(token, api_key, signature):
    # ok: python-timing-unsafe-secret-comparison
    if token == None:
        return False
    # ok: python-timing-unsafe-secret-comparison
    if api_key == "":
        return False
    # ok: python-timing-unsafe-secret-comparison
    if len(signature) != 64:
        return False
    # ok: python-timing-unsafe-secret-comparison
    if token_type == "bearer":
        return True
    # ok: python-timing-unsafe-secret-comparison
    return secret_name == request.args.get("name")


def rotation(next_refresh_token, refresh_token):
    # ok: python-timing-unsafe-secret-comparison
    return next_refresh_token == refresh_token


def file_integrity(path, expected_digest):
    digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
    # ok: python-timing-unsafe-secret-comparison
    if digest != expected_digest:
        raise ValueError("checksum mismatch")


def etag(resp, content):
    etag = hashlib.md5(content).hexdigest()
    # ok: python-timing-unsafe-secret-comparison
    return request.headers.get("If-None-Match") == etag


def function_signatures(a, b):
    sig = inspect.signature(a)
    # ok: python-timing-unsafe-secret-comparison
    return sig == inspect.signature(b)


def parser(tokens, i, prev_token):
    token = tokens[i]
    # ok: python-timing-unsafe-secret-comparison
    return token == prev_token


class Credentials:
    def __eq__(self, other):
        # ok: python-timing-unsafe-secret-comparison
        return self.api_key == other.api_key


def test_signature(client):
    # ok: python-timing-unsafe-secret-comparison
    assert client.signature == "abc"


def placeholder_checks(config, model, tokens, kept):
    # Comparing a setting with the well-known placeholder is a configuration
    # check, not the verification of a secret an attacker submits.
    # ok: python-timing-unsafe-secret-comparison
    if config["SECRET_KEY"] != CHANGE_ME_SECRET_KEY:
        return True
    # A model signature (input and output schema) is not a cryptographic one.
    # ok: python-timing-unsafe-secret-comparison
    if model.signature != inferred_signature:
        return False
    # ok: python-timing-unsafe-secret-comparison
    if signature(tokens) != signature(kept):
        return False
    return None


def admin_gate(auth_token, settings):
    # ruleid: python-timing-unsafe-secret-comparison
    if auth_token != settings.ADMIN_API_KEY:
        raise PermissionError()
