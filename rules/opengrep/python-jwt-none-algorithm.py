# Annotated test file for python-jwt-none-algorithm. Deliberately vulnerable: do not run.
import os

import jwt
from jose import jwt as jose_jwt

SECRET = os.environ["JWT_SECRET"]


def accept(token):
    # ruleid: python-jwt-none-algorithm
    return jwt.decode(token, SECRET, algorithms=["HS256", "none"])


def jose_accept(token):
    # ruleid: python-jwt-none-algorithm
    return jose_jwt.decode(token, SECRET, algorithms=["None"])


def accept_string(token):
    # ruleid: python-jwt-none-algorithm
    return jwt.decode(token, SECRET, algorithms="none")


def accept_ok(token):
    # ok: python-jwt-none-algorithm
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def assertion_header(client_id, payer_id):
    # An unsigned assertion built on purpose for an API that requires it: no verifier
    # in this code accepts it.
    # ok: python-jwt-none-algorithm
    return jwt.encode(payload={"iss": client_id, "payer_id": payer_id}, key=None, algorithm="none")


def issue_ok(user_id):
    # ok: python-jwt-none-algorithm
    return jwt.encode({"sub": user_id}, SECRET, algorithm="HS256")
