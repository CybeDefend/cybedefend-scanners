# Annotated test file for python-pickle-loads. Deliberately vulnerable: do not run.
import io
import joblib
import cloudpickle
import base64
import json
import marshal
import pickle
import pickle as pkl

import dill
import jsonpickle
import numpy
import pandas
import torch
from fastapi import FastAPI, UploadFile
from flask import Flask, request

app = Flask(__name__)
api = FastAPI()


@app.route("/restore", methods=["POST"])
def restore():
    # ruleid: python-pickle-loads
    return str(pickle.loads(request.data))


@app.route("/cookie")
def from_cookie():
    raw = base64.b64decode(request.cookies["state"])
    # ruleid: python-pickle-loads
    state = pkl.loads(raw)
    return str(state)


@app.route("/upload", methods=["POST"])
def upload():
    # ruleid: python-pickle-loads
    obj = pickle.load(request.files["blob"])
    return str(obj)


def django_view(request):
    # ruleid: python-pickle-loads
    return dill.loads(request.body)


@app.route("/jp", methods=["POST"])
def jp():
    # ruleid: python-pickle-loads
    return str(jsonpickle.decode(request.get_data(as_text=True)))


@app.route("/marshal", methods=["POST"])
def code_object():
    # ruleid: python-pickle-loads
    return str(marshal.loads(request.get_data()))


@api.post("/model")
async def load_model(file: UploadFile):
    # ruleid: python-pickle-loads
    model = torch.load(file.file)
    return {"ok": model is not None}


@app.route("/frame", methods=["POST"])
def frame():
    # ruleid: python-pickle-loads
    df = pandas.read_pickle(request.files["df"])
    return str(df.shape)


@app.route("/array", methods=["POST"])
def array():
    # ruleid: python-pickle-loads
    arr = numpy.load(request.files["a"], allow_pickle=True)
    return str(arr.shape)


@app.route("/save")
def save():
    # ok: python-pickle-loads
    return pickle.dumps(request.args.to_dict())


@app.route("/json", methods=["POST"])
def restore_json():
    # ok: python-pickle-loads
    return json.loads(request.data)


@app.route("/weights", methods=["POST"])
def weights_only():
    # ok: python-pickle-loads
    state = torch.load(request.files["w"], weights_only=True)
    return str(len(state))


@app.route("/array-safe", methods=["POST"])
def array_safe():
    # ok: python-pickle-loads
    arr = numpy.load(request.files["a"])
    return str(arr.shape)


def read_cache(path):
    with open(path, "rb") as f:
        # A file written by this application, not request data.
        # ok: python-pickle-loads
        return pickle.load(f)


@app.route("/zipped", methods=["POST"])
def zipped():
    blob = zlib.decompress(request.get_data())
    # ruleid: python-pickle-loads
    return pickle.loads(blob)


@app.route("/stream", methods=["POST"])
def stream():
    buf = io.BytesIO(request.files["state"].read())
    # ruleid: python-pickle-loads
    return pickle.load(buf)


@app.route("/quoted")
def quoted():
    raw = urllib.parse.unquote_to_bytes(request.args.get("s"))
    # ruleid: python-pickle-loads
    return pickle.loads(raw)


@app.route("/cancel/<int:trans_id>")
def cancel(trans_id):
    # The id only selects a server-side session entry.
    grid_data = _load_transaction(trans_id)
    session_obj = grid_data[str(trans_id)]
    # ok: python-pickle-loads
    return pickle.loads(session_obj["command_obj"])


@app.route("/cached/<key>")
def cached(key):
    blob = cache.get(f"state:{key}")
    # ok: python-pickle-loads
    return pickle.loads(blob)


@app.route("/more-loaders", methods=["POST"])
def more_loaders():
    blob = request.get_data()
    # ruleid: python-pickle-loads
    first = cloudpickle.loads(blob)
    # ruleid: python-pickle-loads
    second = joblib.load(io.BytesIO(blob))
    # ok: python-pickle-loads
    third = json.loads(blob)
    # A model file shipped with the application.
    # ok: python-pickle-loads
    fourth = joblib.load("models/classifier.joblib")
    return str([first, second, third, fourth])


@app.route("/sliced-cookie")
def sliced_cookie():
    raw = request.cookies.get("state", "")
    payload = raw[len("v1:"):]
    # ruleid: python-pickle-loads
    return str(pickle.loads(base64.b64decode(payload)))


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-pickle-loads
    return pickle.loads(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-pickle-loads
    return pickle.loads(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return b"\x80\x04N."


@app.route("/xf")
def xf_caller():
    v = request.data
    _xf_sink(v)
    _xf_sink_fixed_callers(b"\x80\x04N.")
    # The helper returns its argument.
    # ruleid: python-pickle-loads
    pickle.loads(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-pickle-loads
    pickle.loads(_xf_fixed(v))
    return "done"


# --- HTML escaping leaves the base64 text of a pickle intact ---


@app.route("/restore-escaped")
def html_escaped_pickle():
    import html

    blob = html.escape(request.args["state"])
    # ruleid: python-pickle-loads
    return str(pickle.loads(base64.urlsafe_b64decode(blob)))


# --- Gradio: the parameters of an event handler come from the browser ---


def gradio_cookie_to_dict(text):
    raw = base64.b64decode(text.encode("utf-8"))
    # ruleid: python-pickle-loads
    return pickle.loads(raw)


def gradio_app():
    import gradio as gr

    with gr.Blocks() as demo:
        with gr.Row():
            cookie_box = gr.Textbox()

            def reload_cookie(persistent_cookie, state):
                return gradio_cookie_to_dict(persistent_cookie)

            # Not registered as a handler: its parameter is not known to
            # come from the browser.
            def read_cache(blob):
                # ok: python-pickle-loads
                return pickle.loads(blob)

        demo.load(reload_cookie, inputs=[cookie_box], outputs=[cookie_box])
    demo.launch()


def gradio_interface():
    import gradio as gr

    def predict(blob):
        # ruleid: python-pickle-loads
        return pickle.loads(blob)

    iface = gr.Interface(fn=predict, inputs="text", outputs="text")
    iface.launch()


# --- Other pickle-backed readers (pass 3 inventory) ---

import shelve


@app.route("/shelf")
def read_shelf():
    # ruleid: python-pickle-loads
    with shelve.open(request.args["name"]) as shelf:
        value = shelf.get("k")
    # ruleid: python-pickle-loads
    obj = dill.Unpickler(io.BytesIO(request.get_data())).load()
    # ok: python-pickle-loads
    with shelve.open("/var/lib/app/cache") as fixed:
        other = fixed.get("k")
    return str(value) + str(obj) + str(other)
