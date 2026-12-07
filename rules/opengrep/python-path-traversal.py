# Annotated test file for python-path-traversal. Deliberately vulnerable: do not run.
import io
import os
from io import BytesIO
import shutil
from pathlib import Path

from django.http import FileResponse
from django.views import View
from fastapi import FastAPI
from fastapi.responses import FileResponse as FastFileResponse
from flask import Flask, request, send_file, send_from_directory
from werkzeug.utils import secure_filename

app = Flask(__name__)
api = FastAPI()
BASE = "/srv/files"
UPLOADS = Path("/srv/uploads")


@app.route("/read")
def read():
    name = request.args["name"]
    # ruleid: python-path-traversal
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()


@app.route("/download/<path:filename>")
def download(filename):
    # ruleid: python-path-traversal
    return send_file(BASE + "/" + filename)


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files["file"]
    # ruleid: python-path-traversal
    f.save(os.path.join("/srv/uploads", f.filename))
    return "ok"


@app.route("/delete", methods=["POST"])
def delete():
    # ruleid: python-path-traversal
    os.remove(f"/srv/files/{request.form['name']}")
    return "ok"


@app.route("/pathlib")
def with_pathlib():
    # ruleid: python-path-traversal
    return (UPLOADS / request.args["name"]).read_text()


def django_view(request):
    # ruleid: python-path-traversal
    return FileResponse(open("/srv/reports/" + request.GET["report"], "rb"))


@api.get("/files/{name}")
async def get_file(name: str):
    # ruleid: python-path-traversal
    return FastFileResponse(f"/srv/files/{name}")


@app.route("/copy")
def copy():
    # ruleid: python-path-traversal
    shutil.copy("/srv/template.txt", request.args["dest"])
    return "ok"


@app.route("/read-safe")
def read_basename():
    name = os.path.basename(request.args["name"])
    # ok: python-path-traversal
    with open(os.path.join(BASE, name)) as fh:
        return fh.read()


@app.route("/upload-safe", methods=["POST"])
def upload_safe():
    f = request.files["file"]
    # ok: python-path-traversal
    f.save(os.path.join("/srv/uploads", secure_filename(f.filename)))
    return "ok"


@app.route("/serve/<path:filename>")
def serve(filename):
    # send_from_directory refuses paths outside the folder.
    # ok: python-path-traversal
    return send_from_directory(BASE, filename)


@app.route("/checked")
def checked():
    path = os.path.realpath(os.path.join(BASE, request.args["name"]))
    if not path.startswith(BASE + os.sep):
        return "forbidden", 403
    # ok: python-path-traversal
    return open(path).read()


@app.route("/by-id")
def by_id():
    doc_id = int(request.args["id"])
    # ok: python-path-traversal
    return open(f"/srv/docs/{doc_id}.txt").read()


@app.route("/fixed")
def fixed():
    # ok: python-path-traversal
    return open("/srv/files/readme.txt").read()


def load(name):
    # A path from the calling code, not from the request.
    # ok: python-path-traversal
    return open(os.path.join(BASE, name)).read()


@app.route("/resolve")
def resolve_only():
    # Resolving a path does not open it.
    # ok: python-path-traversal
    return str(Path(request.args["p"]).resolve())


@app.route("/export")
def export_csv():
    table = request.args.get("table")
    output = dump_csv(name=table)
    # send_file gets an in-memory buffer built by the application.
    # ok: python-path-traversal
    return send_file(output, as_attachment=True)


@app.route("/plugin/<plugin>")
def plugin_config(plugin):
    if plugin in ("alpha", "beta"):
        # ok: python-path-traversal
        return open(os.path.join(BASE, plugin, "config.html")).read()
    return "not found", 404


@app.route("/helper")
def through_helper():
    # todoruleid: python-path-traversal
    return open(build_path(request.args["name"])).read()


def dump_csv(name):
    return name


def build_path(name):
    return os.path.join(BASE, name)


# --- Tornado, aiohttp, Pyramid, Falcon, Sanic, Bottle and AWS Lambda ---
class DownloadHandler(RequestHandler):
    def get(self, name):
        # ruleid: python-path-traversal
        with open("/srv/files/" + name, "rb") as fh:
            self.write(fh.read())

    def post(self):
        # ok: python-path-traversal
        with open(os.path.join("/srv/files", os.path.basename(self.get_body_argument("name"))), "rb") as fh:
            self.write(fh.read())


async def aio_download(request):
    from aiohttp import web
    # ruleid: python-path-traversal
    return web.FileResponse(os.path.join("/srv/files", request.match_info["name"]))


def pyramid_download(request):
    from pyramid.response import FileResponse as PyramidFileResponse
    # ruleid: python-path-traversal
    return PyramidFileResponse("/srv/files/" + request.params["f"], request=request)


async def sanic_download(request):
    from sanic import response as sanic_response
    # ruleid: python-path-traversal
    return await sanic_response.file("/srv/files/" + request.args.get("f"))


def lambda_read(event, context):
    # ruleid: python-path-traversal
    return open("/tmp/" + event["queryStringParameters"]["file"]).read()


def lambda_safe(event, context):
    # ok: python-path-traversal
    return open("/tmp/" + os.path.basename(event["queryStringParameters"]["file"])).read()


@app.route("/cloud/secret", methods=["POST"])
def cloud_secret():
    client_secret_path = request.form.get("secret_path")
    client_secret_path = filename_with_file_manager_path(client_secret_path)
    # ok: python-path-traversal
    with open(client_secret_path, "r", encoding="utf-8") as fh:
        return fh.read()


@app.route("/cloud/raw", methods=["POST"])
def cloud_raw():
    p = os.path.join(BASE, request.form.get("secret_path"))
    # ruleid: python-path-traversal
    with open(p) as fh:
        return fh.read()


@app.route("/cell", methods=["POST"])
def cell():
    data = request.values
    blob = conn.download_binary_data(cur, data)
    # ok: python-path-traversal
    return send_file(BytesIO(blob), as_attachment=True, download_name="binary_data")


@app.route("/dots-guard")
def dots_guard():
    name = request.args.get("name", "")
    if "../" in name:
        return "File name must not include a parent directory", 400
    # ok: python-path-traversal
    return open(f"/srv/reports/{name}").read()


@app.route("/dots-guard-2")
def dots_guard_2():
    name = request.args.get("name", "")
    if ".." not in name:
        # ok: python-path-traversal
        return open("/srv/reports/" + name).read()
    return "no", 400


@app.route("/dot-only")
def dot_only():
    name = request.args.get("name", "")
    # A test for a single dot or an extension does not stop "../".
    if "." in name:
        # ruleid: python-path-traversal
        return open("/srv/reports/" + name).read()
    return "no", 400


@app.route("/path-var")
def path_var():
    target = pathlib.Path("/srv/reports") / request.args["name"]
    # ruleid: python-path-traversal
    body = target.read_text()
    # ruleid: python-path-traversal
    with target.open() as handle:
        body += handle.read()
    fixed = pathlib.Path("/srv/reports") / "summary.txt"
    # ok: python-path-traversal
    return body + fixed.read_text()


@app.route("/path-var-checked")
def path_var_checked():
    base = pathlib.Path("/srv/reports").resolve()
    target = (base / request.args["name"]).resolve()
    if not target.is_relative_to(base):
        return "no", 400
    # ok: python-path-traversal
    return target.read_text()


@app.route("/not-a-path")
def not_a_path():
    upload = request.files["doc"]
    # An uploaded file object, not a path built from the request.
    # ok: python-path-traversal
    return upload.read_text()


@app.route("/sliced-name")
def sliced_name():
    raw = request.args.get("name", "")
    name = raw[1:]
    # ruleid: python-path-traversal
    return open("/srv/reports/" + name).read()


@app.route("/validated-result")
def validated_result():
    path = validate_path_is_safe(request.args.get("path"))
    # ok: python-path-traversal
    return open(os.path.join("/srv/artifacts", path)).read()


@app.route("/validated-effect")
def validated_effect():
    path = request.args.get("path")
    check_file_path(path)
    # ok: python-path-traversal
    return open(os.path.join("/srv/artifacts", path)).read()


@app.route("/renamed-only")
def renamed_only():
    # A helper that only builds the path does not check it.
    path = build_artifact_location(request.args.get("path"))
    # todoruleid: python-path-traversal
    return open(path).read()


class ReportDownloadView(View):
    def get(self, request, *args, **kwargs):
        # ruleid: python-path-traversal
        handle = open(os.path.join("/srv/reports", self.kwargs["name"]), "rb")
        # ok: python-path-traversal
        safe = open(os.path.join("/srv/reports", os.path.basename(self.kwargs["name"])), "rb")
        return FileResponse(handle), safe
