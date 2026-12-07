# Annotated test file for python-cors-wildcard-with-credentials. Deliberately vulnerable: do not run.
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from flask import Flask
from flask_cors import CORS, cross_origin
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware as StarletteCORS

api = FastAPI()
# ruleid: python-cors-wildcard-with-credentials
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True, allow_methods=["*"])

# ruleid: python-cors-wildcard-with-credentials
api.add_middleware(CORSMiddleware, allow_credentials=True, allow_origin_regex=".*")

middleware = [
    # ruleid: python-cors-wildcard-with-credentials
    Middleware(StarletteCORS, allow_origins=["*"], allow_credentials=True),
]

app = Flask(__name__)
# ruleid: python-cors-wildcard-with-credentials
CORS(app, supports_credentials=True)


# ruleid: python-cors-wildcard-with-credentials
@cross_origin(origins="*", supports_credentials=True)
def api_view():
    return "ok"


# ruleid: python-cors-wildcard-with-credentials
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# ok: python-cors-wildcard-with-credentials
api.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["GET"])

# ok: python-cors-wildcard-with-credentials
api.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)

# ok: python-cors-wildcard-with-credentials
CORS(app, origins=["https://app.example.com"], supports_credentials=True)

# ok: python-cors-wildcard-with-credentials
CORS(app)

# ok: python-cors-wildcard-with-credentials
CORS_ALLOWED_ORIGINS = ["https://app.example.com"]
