# Annotated test file for python-jwt-hardcoded-secret. Deliberately vulnerable: do not run.
import os

import jwt
from flask import Flask
from jose import jwt as jose_jwt

app = Flask(__name__)


def issue(user_id):
    # ruleid: python-jwt-hardcoded-secret
    return jwt.encode({"sub": user_id}, "my-super-secret", algorithm="HS256")


def verify(token):
    # ruleid: python-jwt-hardcoded-secret
    return jwt.decode(token, key="my-super-secret", algorithms=["HS256"])


def jose_issue(user_id):
    # ruleid: python-jwt-hardcoded-secret
    return jose_jwt.encode({"sub": user_id}, "jose-secret-value", algorithm="HS256")


# ruleid: python-jwt-hardcoded-secret
app.config["JWT_SECRET_KEY"] = "flask-jwt-extended-secret"


def issue_ok(user_id):
    # ok: python-jwt-hardcoded-secret
    return jwt.encode({"sub": user_id}, os.environ["JWT_SECRET"], algorithm="HS256")


def verify_ok(token, public_key):
    # ok: python-jwt-hardcoded-secret
    return jwt.decode(token, public_key, algorithms=["RS256"])


# ok: python-jwt-hardcoded-secret
app.config["JWT_SECRET_KEY"] = os.environ["JWT_SECRET_KEY"]
