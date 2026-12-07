# Annotated test file for python-jwt-decode-without-verification. Deliberately vulnerable: do not run.
import jwt
from jose import jwt as jose_jwt

SECRET = "loaded-elsewhere"


def current_user(token):
    # ruleid: python-jwt-decode-without-verification
    claims = jwt.decode(token, options={"verify_signature": False})
    return claims["sub"]


def current_user_alg(token):
    # ruleid: python-jwt-decode-without-verification
    return jwt.decode(token, algorithms=["HS256"], options={"verify_exp": True, "verify_signature": False})


def legacy(token):
    # ruleid: python-jwt-decode-without-verification
    return jwt.decode(token, SECRET, verify=False)


def jose_user(token):
    # ruleid: python-jwt-decode-without-verification
    return jose_jwt.decode(token, SECRET, options={"verify_signature": False})


def verified(token):
    # ok: python-jwt-decode-without-verification
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def verified_no_exp(token):
    # ok: python-jwt-decode-without-verification
    return jwt.decode(token, SECRET, algorithms=["HS256"], options={"verify_exp": False})


def key_id(token):
    # ok: python-jwt-decode-without-verification
    return jwt.get_unverified_header(token)["kid"]


def more_decodes(token, key):
    # ok: python-jwt-decode-without-verification
    header = jwt.get_unverified_header(token)
    # ok: python-jwt-decode-without-verification
    claims = jwt.decode(token, key, algorithms=["HS256"])
    return header, claims
