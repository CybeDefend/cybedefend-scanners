# Annotated test file for python-xpath-injection. Deliberately vulnerable: do not run.
from fastapi import FastAPI
from flask import Flask, request
from lxml import etree

app = Flask(__name__)
api = FastAPI()
TREE = etree.parse("users.xml")


@app.route("/user")
def user():
    name = request.args["name"]
    # ruleid: python-xpath-injection
    return str(TREE.xpath("//user[@name='" + name + "']/email/text()"))


@app.route("/login", methods=["POST"])
def login():
    query = f"//user[@name='{request.form['u']}' and @password='{request.form['p']}']"
    # ruleid: python-xpath-injection
    return str(bool(TREE.getroot().xpath(query)))


@api.get("/role")
async def role(role: str):
    # ruleid: python-xpath-injection
    find = etree.XPath("//user[@role='%s']" % role)
    return {"n": len(find(TREE))}


@app.route("/user-safe")
def user_safe():
    # ok: python-xpath-injection
    return str(TREE.xpath("//user[@name=$name]/email/text()", name=request.args["name"]))


@app.route("/all")
def all_users():
    # ok: python-xpath-injection
    return str(TREE.xpath("//user/@name"))


def by_tag(tag):
    # ok: python-xpath-injection
    return TREE.xpath("//" + tag)
