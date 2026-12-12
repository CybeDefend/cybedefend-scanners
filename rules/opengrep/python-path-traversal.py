# Annotated test file for python-path-traversal. Deliberately vulnerable: do not run.
import io
import os
from io import BytesIO
import shutil
import configparser
import hashlib
from collections import namedtuple
import urllib.parse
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
    output = io.BytesIO()
    write_table(output, name)
    return output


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


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-path-traversal
    return open(os.path.join(BASE, value))


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-path-traversal
    return open(os.path.join(BASE, value))


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "notes.txt"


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
    _xf_sink_fixed_callers("notes.txt")
    # The helper returns its argument.
    # ruleid: python-path-traversal
    open(os.path.join(BASE, _xf_same(v)))
    # The helper returns a fixed value.
    # ok: python-path-traversal
    open(os.path.join(BASE, _xf_fixed(v)))
    # The helper converts the value to a number.
    # ok: python-path-traversal
    open(os.path.join(BASE, _xf_number(v)))
    # The helper refuses a value outside a fixed list.
    # ok: python-path-traversal
    open(os.path.join(BASE, _xf_allowed(v)))
    return "done"


# --- Calls the analysis cannot resolve (taint_assume_safe_functions) ---
@app.route("/xf/book")
def xf_book_cover():
    book_id = request.form.get("book_id")
    # A record looked up by its identifier: its path comes from the database,
    # not from the request.
    book = library.get_book(book_id)
    # ok: python-path-traversal
    cover = open(os.path.join(BASE, book.path, "cover.jpg"), "rb")
    # A method of an object the analysis knows nothing about could also hand
    # the value back unchanged; it is not followed.
    name = plugin_registry.resolve_name(request.args["name"])
    # todoruleid: python-path-traversal
    extra = open(os.path.join(BASE, name), "rb")
    return cover.read() + extra.read()


@app.route("/xf/chain")
def xf_library_chain():
    name = request.args["name"]
    name = urllib.parse.unquote_plus(name)
    name = str(name).strip()
    # ruleid: python-path-traversal
    first = open(os.path.join(BASE, name)).read()
    # The same library functions with fixed arguments.
    # ok: python-path-traversal
    second = open(os.path.join(BASE, "reports", "summary.txt")).read()
    # ok: python-path-traversal
    third = open(os.path.join(BASE, str("notes.txt"))).read()
    # The engine carries the value of str(name) on the name str itself: a
    # later str(...) of an expression that is not a literal is reported too.
    # todook: python-path-traversal
    fourth = open(os.path.join(BASE, str(Path("notes.txt")))).read()
    return first + second + third + fourth


@app.route("/xf/store")
def xf_store_and_lookup():
    name = request.args["name"]
    # The value is stored under one key and another key is read back.
    conf = configparser.ConfigParser()
    conf.add_section("files")
    conf.set("files", "fixed", "notes.txt")
    conf.set("files", "asked", name)
    # ok: python-path-traversal
    first = open(os.path.join(BASE, conf.get("files", "fixed"))).read()
    # A database row selected with the request value.
    document = Document.objects.filter(owner=name).first()
    # ok: python-path-traversal
    second = open(document.storage_path).read()
    return first + second


UploadRecord = namedtuple("UploadRecord", "stored_path title")


@app.route("/xf/upload", methods=["POST"])
def xf_upload_record():
    upload = request.files["file"]
    stored = os.path.join(BASE, "incoming", hashlib.md5(upload.filename.encode()).hexdigest())
    upload.save(stored)
    record = UploadRecord(stored_path=stored, title=upload.filename)
    # The record holds a path chosen by the server next to the name sent by
    # the client: the whole record is not request data.
    # ok: python-path-traversal
    os.remove(record.stored_path)
    # A class the analysis cannot open (a namedtuple, a dataclass, a library
    # model) does not carry the value of its fields either.
    # todoruleid: python-path-traversal
    return open(os.path.join(BASE, record.title)).read()


# --- A safe_join of the application, a digest, a containment check ---


def safe_join(directory, path):
    fullpath = os.path.normpath(os.path.join(directory, path))
    if not fullpath.startswith(str(directory)):
        raise ValueError("outside")
    return fullpath


def is_in_or_equal(path_1, path_2):
    try:
        Path(path_1).relative_to(Path(path_2))
        return True
    except ValueError:
        return False


@api.get("/static/{path:path}")
def own_safe_join(path: str):
    static_file = safe_join("/srv/static", path)
    # ok: python-path-traversal
    return FastFileResponse(static_file)


@api.get("/raw/{path:path}")
def plain_join(path: str):
    # ruleid: python-path-traversal
    return FastFileResponse(os.path.join("/srv/static", path))


@api.get("/raw-kw/{path:path}")
def plain_join_keyword(path: str):
    # ruleid: python-path-traversal
    return FastFileResponse(path=os.path.join("/srv/static", path))


@api.get("/file={path_or_url:path}")
def containment_check(path_or_url: str):
    abs_path = Path(path_or_url).resolve()
    if not is_in_or_equal(abs_path, "/srv/uploads"):
        raise ValueError("not allowed")
    # ok: python-path-traversal
    return FastFileResponse(abs_path)


# The same check inside a generator is not seen by the engine.
@api.get("/file-any={path_or_url:path}")
def containment_check_any(path_or_url: str):
    abs_path = Path(path_or_url).resolve()
    if not any(is_in_or_equal(abs_path, allowed) for allowed in ["/srv/uploads", "/srv/cache"]):
        raise ValueError("not allowed")
    # todook: python-path-traversal
    return FastFileResponse(abs_path)


@api.post("/upload-digest")
def digest_folder(upload_id: str):
    folder = Path("/srv/uploads") / hashlib.sha256(upload_id.encode()).hexdigest()
    hasher = hashlib.sha1()
    hasher.update(upload_id.encode())
    other = Path("/srv/uploads") / hasher.hexdigest()
    # ok: python-path-traversal
    os.rename("/tmp/incoming", folder)
    # ok: python-path-traversal
    os.rename("/tmp/incoming", other)


# --- The resolved path is checked against the base folder ---


@api.get("/resources/{key}/{path:path}")
def resolved_relative_to(key: str, path: str):
    filepath = Path("/srv/resources") / key / path
    try:
        filepath.resolve().relative_to(Path("/srv/resources").resolve())
    except ValueError as e:
        raise PermissionError("forbidden") from e
    # ok: python-path-traversal
    return FastFileResponse(filepath)


@api.get("/resources-open/{path:path}")
def not_checked(path: str):
    filepath = Path("/srv/resources") / path
    # ruleid: python-path-traversal
    return FastFileResponse(filepath)


@api.get("/realpath/{path:path}")
def realpath_prefix(path: str):
    full = os.path.join("/srv/data", path)
    if not os.path.realpath(full).startswith("/srv/data/"):
        raise PermissionError("forbidden")
    # ok: python-path-traversal
    return open(file=full, encoding="utf-8").read()


@api.get("/realpath-open/{path:path}")
def keyword_open(path: str):
    full = os.path.join("/srv/data", path)
    # ruleid: python-path-traversal
    return open(file=full, encoding="utf-8").read()


@api.get("/realpath-var/{path:path}")
def realpath_in_variable(path: str):
    full = os.path.join("/srv/data", path)
    real = os.path.realpath(full)
    if not real.startswith("/srv/data/"):
        raise PermissionError("forbidden")
    # ok: python-path-traversal
    return open(full).read()


# Resolving the path without comparing it checks nothing.
@api.get("/realpath-logged/{path:path}")
def realpath_only_logged(path: str):
    full = os.path.join("/srv/data", path)
    real = os.path.realpath(full)
    print(real)
    # ruleid: python-path-traversal
    return open(full).read()


@api.get("/pathlib-check/{path:path}")
def pathlib_is_relative_to(path: str):
    if not Path(path).resolve().is_relative_to("/srv/data"):
        raise PermissionError("forbidden")
    # ok: python-path-traversal
    return open(path).read()


# --- Django keeps only the base name of an uploaded file ---
from django.core.files.uploadedfile import UploadedFile


def dj_store_upload(request):
    upload = request.FILES.get("file")
    target = os.path.join("/srv/assets", upload.name)
    # ok: python-path-traversal
    with open(target, "wb") as out:
        for chunk in upload.chunks():
            out.write(chunk)
    # The name sent in another field of the form is not cleaned.
    renamed = os.path.join("/srv/assets", request.POST["name"])
    # ruleid: python-path-traversal
    with open(renamed, "wb") as out:
        out.write(upload.read())


def dj_write_upload(owner, upload_file: UploadedFile):
    name, extension = os.path.splitext(upload_file.name)
    # ok: python-path-traversal
    with open(os.path.join("/srv/assets", name + extension), "wb") as out:
        out.write(upload_file.read())


def dj_upload_view(request):
    return dj_write_upload(request.user, request.FILES["file"])


# --- the checked path is not the first argument of the validator; format predicates ---
MD5_REGEX = r"^[0-9a-f]{32}$"


def dj_read_device_file(request):
    fil = request.GET["file"]
    md5_hash = request.GET["hash"]
    if not is_md5(md5_hash):
        return HttpResponseBadRequest()
    src = Path(settings.UPLD_DIR) / md5_hash / "device"
    sfile = src / fil
    if not is_safe_path(src.as_posix(), sfile.as_posix(), fil):
        return HttpResponseBadRequest()
    # ok: python-path-traversal
    return HttpResponse(sfile.read_text())


def dj_read_device_file_unchecked(request):
    fil = request.GET["file"]
    md5_hash = request.GET["hash"]
    if not is_md5(md5_hash):
        return HttpResponseBadRequest()
    sfile = Path(settings.UPLD_DIR) / md5_hash / "device" / fil
    # The digest was checked, the file name was not.
    # ruleid: python-path-traversal
    return HttpResponse(sfile.read_text())


def dj_delete_scan(request):
    md5_hash = request.POST["md5"]
    if not re.match(MD5_REGEX, md5_hash):
        return HttpResponseBadRequest()
    # ok: python-path-traversal
    shutil.rmtree(os.path.join(settings.UPLD_DIR, md5_hash))
    return HttpResponse("deleted")


def dj_delete_scan_loose(request):
    name = request.POST["name"]
    # search() finds the pattern anywhere: the rest of the value is free.
    if not re.search("[0-9a-f]{32}", name):
        return HttpResponseBadRequest()
    # ruleid: python-path-traversal
    shutil.rmtree(os.path.join(settings.UPLD_DIR, name))
    return HttpResponse("deleted")


def dj_read_checked_pair(request):
    fil = request.GET["file"]
    src = Path(settings.UPLD_DIR)
    sfile = src / fil
    if not is_safe_path(src, sfile):
        return HttpResponseBadRequest()
    # ok: python-path-traversal
    with open(sfile) as handle:
        return HttpResponse(handle.read())


def dj_read_checked_second_operand(request):
    fil = request.GET["file"]
    src = Path(settings.UPLD_DIR)
    sfile = src / fil
    # The validator is the second operand of "or": the engine takes it as
    # run on some paths only and keeps the value marked after the test.
    if is_pipe_or_link(sfile) or not is_safe_path(src, sfile):
        return HttpResponseBadRequest()
    # todook: python-path-traversal
    with open(sfile) as handle:
        return HttpResponse(handle.read())
