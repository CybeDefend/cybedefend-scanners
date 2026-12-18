# Annotated test file for python-xpath-injection. Deliberately vulnerable: do not run.
from fastapi import FastAPI
from flask import Flask, request
from lxml import etree
import elementpath
from selenium.webdriver.common.by import By
import lxml.etree as LET
import xml.etree.ElementTree as ET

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


@app.route("/employee")
def employee():
    emp = request.form.get("id", "")
    root = ET.parse("employees.xml")
    query = f"/Employees/Employee[@emplid='{emp}']"
    # ruleid: python-xpath-injection
    nodes = elementpath.select(root, query)
    # ruleid: python-xpath-injection
    more = list(elementpath.iter_select(root, "/Employees/Employee[@name='" + request.form["n"] + "']"))
    return str(len(nodes) + len(more))


@app.route("/employee-selector")
def employee_selector():
    # ruleid: python-xpath-injection
    selector = elementpath.Selector("//Employee[@dept='%s']" % request.args["dept"])
    return str(selector.select(ET.parse("employees.xml")))


@app.route("/employee-quote-check")
def employee_quote_check():
    emp = request.args.get("id", "")
    if "'" in emp:
        return "The id must not contain a quote", 400
    root = LET.parse("employees.xml")
    # ok: python-xpath-injection
    return str(root.xpath(f"/Employees/Employee[@emplid='{emp}']"))


@app.route("/employee-number")
def employee_number():
    emp = int(request.args.get("id", "0"))
    # ok: python-xpath-injection
    return str(TREE.xpath("/Employees/Employee[@emplid=%d]" % emp))


@app.route("/employee-allowlist")
def employee_allowlist():
    dept = request.args.get("dept")
    if dept not in ("sales", "support"):
        return "unknown", 400
    # ok: python-xpath-injection
    return str(TREE.xpath("//Employee[@dept='" + dept + "']"))


@app.route("/aliased")
def aliased():
    expr = "//user[@name='{}']".format(request.args.get("name"))
    # ruleid: python-xpath-injection
    compiled = LET.XPath(expr)
    # ruleid: python-xpath-injection
    return str(LET.parse("users.xml").xpath(expr, namespaces={"a": "urn:a"}))


@app.route("/sliced")
def sliced():
    raw = request.args.get("name", "")
    name = raw[:32]
    # ruleid: python-xpath-injection
    return str(TREE.xpath("//user[@name='" + name + "']"))


@app.route("/variables")
def variables():
    find = etree.XPath("//user[@name=$name]")
    # ok: python-xpath-injection
    return str(find(TREE, name=request.args["name"]))


@app.route("/constant-select")
def constant_select():
    # ok: python-xpath-injection
    return str(elementpath.select(ET.parse("employees.xml"), "/Employees/Employee/@name"))


@app.route("/find-on-page")
def find_on_page():
    text = request.args.get("text", "")
    # ruleid: python-xpath-injection
    found = driver.find_elements(By.XPATH, f"//*[contains(text(), '{text}')]")
    # ok: python-xpath-injection
    by_id = driver.find_element(By.ID, text)
    # ok: python-xpath-injection
    fixed = driver.find_elements(By.XPATH, "//button[@type='submit']")
    return str(len(found)) + str(by_id) + str(fixed)


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-xpath-injection
    return TREE.xpath("//user[@name='" + value + "']/email/text()")


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-xpath-injection
    return TREE.xpath("//user[@name='" + value + "']/email/text()")


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "fixed"


def _xf_number(value):
    return str(int(value))


def _xf_allowed(value):
    if value not in XF_ALLOWED:
        raise ValueError(value)
    return value


@app.route("/xf")
def xf_caller():
    v = request.args["v"]
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-xpath-injection
    TREE.xpath("//user[@name='" + _xf_same(v) + "']/email/text()")
    # The helper returns a fixed value.
    # ok: python-xpath-injection
    TREE.xpath("//user[@name='" + _xf_fixed(v) + "']/email/text()")
    # The helper converts the value to a number.
    # ok: python-xpath-injection
    TREE.xpath("//user[@name='" + _xf_number(v) + "']/email/text()")
    # The helper refuses a value outside a fixed list.
    # ok: python-xpath-injection
    TREE.xpath("//user[@name='" + _xf_allowed(v) + "']/email/text()")
    return "done"


# --- The expression is written piece by piece into a text buffer ---


@app.route("/employee-buffer")
def xpath_string_buffer():
    import io

    root = etree.parse("employees.xml")
    buf = io.StringIO()
    buf.write("/Employees/Employee[@emplid='")
    buf.write(request.args["id"])
    buf.write("']")
    query = buf.getvalue()
    # ruleid: python-xpath-injection
    return str(root.xpath(query))


@app.route("/employee-buffer-fixed")
def xpath_string_buffer_fixed():
    import io

    root = etree.parse("employees.xml")
    buf = io.StringIO()
    buf.write("/Employees/Employee[@emplid='")
    buf.write("42")
    buf.write("']")
    # ok: python-xpath-injection
    return str(root.xpath(buf.getvalue()))


# --- ElementTree and lxml find family, XPathEvaluator ---

import re
from bs4 import BeautifulSoup


@app.route("/et-find")
def et_find():
    name = request.args["name"]
    root = ET.parse("users.xml").getroot()
    # ruleid: python-xpath-injection
    user = root.find(".//user[@name='" + name + "']")
    # ruleid: python-xpath-injection
    emails = root.findall(f".//user[@name='{name}']/email")
    # ok: python-xpath-injection
    everyone = root.findall(".//user")
    return str(user) + str(emails) + str(everyone)


@app.route("/lxml-evaluator")
def lxml_evaluator():
    name = request.args["name"]
    doc = LET.fromstring(open("users.xml", "rb").read())
    evaluate = LET.XPathEvaluator(doc)
    # ruleid: python-xpath-injection
    hits = evaluate("//user[@name='" + name + "']")
    # ok: python-xpath-injection
    bound = evaluate("//user[@name=$name]", name=name)
    # ruleid: python-xpath-injection
    first = doc.findtext("user[@name='" + name + "']/email")
    return str(hits) + str(bound) + str(first)


@app.route("/not-xml")
def not_xml():
    word = request.args["word"]
    soup = BeautifulSoup(open("page.html").read(), "html.parser")
    # ok: python-xpath-injection
    tags = soup.findall(word)
    # ok: python-xpath-injection
    numbers = re.findall(r"\d+", word)
    return str(tags) + str(numbers)


# --- Agent tools: the model fills in the text a browser agent looks for ---

from selenium.webdriver.common.by import By
from smolagents import tool


@tool
def search_item_ctrl_f(text: str, nth_result: int = 1) -> str:
    # ruleid: python-xpath-injection
    elements = driver.find_elements(By.XPATH, f"//*[contains(text(), '{text}')]")
    return str(len(elements))


def _escape_xpath_string(s: str) -> str:
    if "'" not in s:
        return f"'{s}'"
    if '"' not in s:
        return f'"{s}"'
    return "concat(" + ", \"'\", ".join(f"'{p}'" for p in s.split("'")) + ")"


@tool
def search_item_escaped(text: str) -> str:
    escaped = _escape_xpath_string(text)
    # ok: python-xpath-injection
    elements = driver.find_elements(By.XPATH, f"//*[contains(text(), {escaped})]")
    return str(len(elements)) + text


def search_helper(text: str) -> str:
    # Not a tool: nothing says the model fills in the argument.
    # ok: python-xpath-injection
    elements = driver.find_elements(By.XPATH, f"//*[contains(text(), '{text}')]")
    return str(len(elements))
