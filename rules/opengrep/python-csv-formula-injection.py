# Annotated test file for python-csv-formula-injection. Deliberately vulnerable: do not run.
import csv
import io
import re

import openpyxl
import pandas as pd
import xlsxwriter
from django.http import HttpResponse
from flask import Flask, request

app = Flask(__name__)

FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value):
    if isinstance(value, str) and value.startswith(FORMULA_PREFIXES):
        return "'" + value
    return value


@app.route("/export")
def flask_export():
    name = request.args.get("name")
    buf = io.StringIO()
    writer = csv.writer(buf)
    # ruleid: python-csv-formula-injection
    writer.writerow(["Name", name])
    # ruleid: python-csv-formula-injection
    writer.writerows([[f"Report for {name}"]])
    # ok: python-csv-formula-injection
    writer.writerow(["Name", safe_cell(name)])
    # ok: python-csv-formula-injection
    writer.writerow(["Name", "'" + name])
    # ok: python-csv-formula-injection
    writer.writerow(["Count", int(request.args["count"])])
    # ok: python-csv-formula-injection
    writer.writerow(["Name", "Email"])
    return buf.getvalue()


@app.route("/dict", methods=["POST"])
def flask_dict():
    data = request.get_json()
    w = csv.DictWriter(io.StringIO(), fieldnames=["title", "note"])
    row = {"title": data["title"], "note": data.get("note", "").strip()}
    # ruleid: python-csv-formula-injection
    w.writerow(row)


def django_export(request):
    response = HttpResponse(content_type="text/csv")
    writer = csv.writer(response)
    comment = request.POST["comment"]
    if comment.startswith(("=", "+", "-", "@")):
        comment = "'" + comment
    # ok: python-csv-formula-injection
    writer.writerow([comment])
    title = re.sub(r"^([=+\-@])", r"'\1", request.GET["title"])
    # ok: python-csv-formula-injection
    writer.writerow([title])
    # Rows read back from the database are stored data, not request text (known limit).
    orders = Order.objects.filter(customer=request.GET["customer"])
    for order in orders:
        # ok: python-csv-formula-injection
        writer.writerow([order.reference, order.note])
    status = request.GET["status"]
    if status in ("open", "closed"):
        # ok: python-csv-formula-injection
        writer.writerow([status])
    return response


@app.route("/pandas", methods=["POST"])
def pandas_export():
    rows = request.json["rows"]
    df = pd.DataFrame(rows)
    # ruleid: python-csv-formula-injection
    df.to_csv("/tmp/out.csv")
    # ruleid: python-csv-formula-injection
    pd.DataFrame({"label": [request.form["label"]]}).to_excel("out.xlsx")
    # ok: python-csv-formula-injection
    pd.DataFrame({"a": [1, 2]}).to_csv("const.csv")


@app.route("/xlsx", methods=["POST"])
def xlsx_export():
    label = request.form["label"]
    wb = openpyxl.Workbook()
    ws = wb.active
    # ruleid: python-csv-formula-injection
    ws.append([label, 1])
    # ruleid: python-csv-formula-injection
    ws["A1"] = label
    # ruleid: python-csv-formula-injection
    ws.cell(row=2, column=1, value=label)
    # ok: python-csv-formula-injection
    ws.cell(row=2, column=2, value=len(label))
    cell = ws["B3"]
    # ruleid: python-csv-formula-injection
    cell.value = label
    workbook = xlsxwriter.Workbook("out.xlsx")
    worksheet = workbook.add_worksheet()
    # ruleid: python-csv-formula-injection
    worksheet.write(0, 0, label)
    # ok: python-csv-formula-injection
    worksheet.write_string(0, 1, label)
    # ruleid: python-csv-formula-injection
    worksheet.write_formula("C1", label)
    items = []
    # ok: python-csv-formula-injection
    items.append(label)
    rows = []
    # ok: python-csv-formula-injection
    rows.append([label])
    news = open("news.txt", "w")
    # ok: python-csv-formula-injection
    news.write(label)


def not_a_request(path):
    with open(path) as fh:
        rows = list(csv.reader(fh))
    out = csv.writer(open("copy.csv", "w"))
    # ok: python-csv-formula-injection
    out.writerows(rows)


@app.route("/download_csv")
@requires_cache(["df"])
def download_csv(user, id, df):
    # A DataFrame handed in by a decorator is not request text.
    # ok: python-csv-formula-injection
    return df.to_csv()


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    writer = csv.writer(io.StringIO())
    # ruleid: python-csv-formula-injection
    return writer.writerow(["Name", value])


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    writer = csv.writer(io.StringIO())
    # ok: python-csv-formula-injection
    return writer.writerow(["Name", value])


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
    writer = csv.writer(io.StringIO())
    _xf_sink(v)
    _xf_sink_fixed_callers("fixed")
    # The helper returns its argument.
    # ruleid: python-csv-formula-injection
    writer.writerow(["Name", _xf_same(v)])
    # The helper returns a fixed value.
    # ok: python-csv-formula-injection
    writer.writerow(["Name", _xf_fixed(v)])
    # The helper converts the value to a number.
    # ok: python-csv-formula-injection
    writer.writerow(["Name", _xf_number(v)])
    # The helper refuses a value outside a fixed list.
    # ok: python-csv-formula-injection
    writer.writerow(["Name", _xf_allowed(v)])
    return "done"
