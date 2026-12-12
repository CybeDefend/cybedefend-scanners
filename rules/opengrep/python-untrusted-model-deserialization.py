# Annotated test file for python-untrusted-model-deserialization. Deliberately vulnerable: do not run.
import io
import pickle
import urllib.request

import joblib
import numpy as np
import requests
import torch
from huggingface_hub import hf_hub_download, snapshot_download
from safetensors.torch import load_file


def sklearn_from_hub(repo_id):
    path = hf_hub_download(repo_id=repo_id, filename="model.joblib")
    # ruleid: python-untrusted-model-deserialization
    return joblib.load(path)


def pickle_from_url(url):
    resp = requests.get(url, timeout=30)
    # ruleid: python-untrusted-model-deserialization
    return pickle.loads(resp.content)


def pickle_file_from_url(url):
    local, _ = urllib.request.urlretrieve(url, "/tmp/model.pkl")
    with open(local, "rb") as fh:
        # ruleid: python-untrusted-model-deserialization
        return pickle.load(fh)


def torch_from_snapshot(repo_id):
    folder = snapshot_download(repo_id)
    # ruleid: python-untrusted-model-deserialization
    return torch.load(folder + "/pytorch_model.bin", map_location="cpu")


def numpy_from_url(url):
    data = requests.get(url, timeout=30).content
    # ruleid: python-untrusted-model-deserialization
    return np.load(io.BytesIO(data), allow_pickle=True)


def torch_weights_only(repo_id):
    path = hf_hub_download(repo_id=repo_id, filename="pytorch_model.bin")
    # ok: python-untrusted-model-deserialization
    return torch.load(path, map_location="cpu", weights_only=True)


def safetensors_from_hub(repo_id):
    path = hf_hub_download(repo_id=repo_id, filename="model.safetensors")
    # ok: python-untrusted-model-deserialization
    return load_file(path)


def numpy_no_pickle(url):
    data = requests.get(url, timeout=30).content
    # ok: python-untrusted-model-deserialization
    return np.load(io.BytesIO(data))


def local_model():
    # A model shipped with the application, not downloaded.
    # ok: python-untrusted-model-deserialization
    return joblib.load("models/classifier.joblib")


def status_only(url):
    code = requests.get(url, timeout=5).status_code
    # ok: python-untrusted-model-deserialization
    return pickle.loads(cache_blob(code))


def cache_blob(code):
    return b""


# --- Flows across functions (Opengrep 2.1.0, --enable-interfile) ---


def _xf_sink(value):
    # Called by xf_caller() with a request value: reported here, on the sink.
    # ruleid: python-untrusted-model-deserialization
    return joblib.load(value)


def _xf_sink_fixed_callers(value):
    # Every caller passes a fixed value.
    # ok: python-untrusted-model-deserialization
    return joblib.load(value)


def _xf_same(value):
    return value


def _xf_fixed(value):
    return "models/local.joblib"


def xf_caller(repo_id):
    v = hf_hub_download(repo_id=repo_id, filename="model.joblib")
    _xf_sink(v)
    _xf_sink_fixed_callers("models/local.joblib")
    # The helper returns its argument.
    # ruleid: python-untrusted-model-deserialization
    joblib.load(_xf_same(v))
    # The helper returns a fixed value.
    # ok: python-untrusted-model-deserialization
    joblib.load(_xf_fixed(v))
    return "done"
