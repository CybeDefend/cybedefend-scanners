# Annotated test file for python-mongodb-injection. Deliberately vulnerable: do not run.
import json

import bson
from bson import ObjectId
from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
db = MongoClient().app
users_collection = db.users


@app.route("/login", methods=["POST"])
def login():
    body = request.get_json()
    # ruleid: python-mongodb-injection
    user = db.users.find_one({"username": body["username"], "password": body["password"]})
    return {"ok": user is not None}


@app.route("/search", methods=["POST"])
def search():
    # ruleid: python-mongodb-injection
    docs = list(users_collection.find(request.json))
    return {"n": len(docs)}


@app.route("/where")
def where():
    name = request.args.get("name")
    # ruleid: python-mongodb-injection
    docs = db.users.find({"$where": "this.name == '" + name + "'"})
    return {"n": len(list(docs))}


@app.route("/where-fstring")
def where_fstring():
    # ruleid: python-mongodb-injection
    docs = db["orders"].find({"status": "open", "$where": f"this.total > {request.args['min']}"})
    return {"n": len(list(docs))}


@app.route("/raw", methods=["POST"])
def raw():
    data = json.loads(request.data)
    # ruleid: python-mongodb-injection
    n = db.users.count_documents({"$or": [{"email": data["email"]}, {"login": "x"}]})
    return {"n": n}


@app.route("/update", methods=["POST"])
def update():
    payload = request.json
    # ruleid: python-mongodb-injection
    db.users.update_one(filter={"token": payload.get("token")}, update={"$set": {"seen": True}})
    return {}


@app.route("/query-string")
def query_string():
    # Query string values are strings: they cannot carry an operator.
    # ok: python-mongodb-injection
    user = db.users.find_one({"username": request.args.get("username")})
    return {"ok": user is not None}


@app.route("/cast", methods=["POST"])
def cast():
    body = request.get_json()
    # ok: python-mongodb-injection
    user = db.users.find_one({"username": str(body["username"]), "password": str(body["password"])})
    # ok: python-mongodb-injection
    doc = db.items.find_one({"_id": ObjectId(body["id"])})
    # ok: python-mongodb-injection
    page = db.items.find({"owner": "me"}).limit(int(body["limit"]))
    return {"ok": user is not None}


@app.route("/typed", methods=["POST"])
def typed():
    body = request.get_json()
    username = body.get("username")
    if not isinstance(username, str):
        return {"error": "bad"}, 400
    # ok: python-mongodb-injection
    user = db.users.find_one({"username": username})
    return {"ok": user is not None}


@app.route("/eq", methods=["POST"])
def eq():
    body = request.get_json()
    # ok: python-mongodb-injection
    user = db.users.find_one({"username": {"$eq": body["username"]}})
    return {"ok": user is not None}


@app.route("/schema", methods=["POST"])
def schema():
    data = LoginSchema().load(request.get_json())
    # ok: python-mongodb-injection
    user = db.users.find_one({"username": data["username"]})
    return {"ok": user is not None}


@app.route("/constant-where")
def constant_where():
    # ok: python-mongodb-injection
    docs = db.users.find({"$where": "this.a > this.b"})
    return {"n": len(list(docs))}


def not_mongo(text):
    # ok: python-mongodb-injection
    return text.find(request.json["needle"])


@app.route("/more-mongo", methods=["POST"])
def more_mongo():
    body = request.get_json()
    # ruleid: python-mongodb-injection
    first = db.users.find_one({"name": body["name"]})
    # A value cast to str cannot be an operator document.
    # ok: python-mongodb-injection
    second = db.users.find_one({"name": str(body["name"])})
    # A query-string value is always a string.
    # ok: python-mongodb-injection
    third = db.users.find_one({"name": request.args.get("name")})
    return str([first, second, third])
