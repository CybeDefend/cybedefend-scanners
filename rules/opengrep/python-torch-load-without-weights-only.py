# Annotated test file for python-torch-load-without-weights-only. Deliberately vulnerable: do not run.
import torch
from safetensors.torch import load_file


def load_checkpoint(path):
    # ruleid: python-torch-load-without-weights-only
    return torch.load(path, map_location="cpu", weights_only=False)


def load_default(path):
    # ruleid: python-torch-load-without-weights-only
    state = torch.load(path)
    return state


def load_open(path):
    with open(path, "rb") as f:
        # ruleid: python-torch-load-without-weights-only
        return torch.load(f, map_location="cpu")


def from_url(url):
    # ruleid: python-torch-load-without-weights-only
    return torch.hub.load_state_dict_from_url(url, weights_only=False)


def weights(path):
    # ok: python-torch-load-without-weights-only
    return torch.load(path, map_location="cpu", weights_only=True)


def from_url_safe(url):
    # ok: python-torch-load-without-weights-only
    return torch.hub.load_state_dict_from_url(url)


def safetensors(path):
    # ok: python-torch-load-without-weights-only
    return load_file(path)


def forwarded(path, **kwargs):
    # The caller decides: weights_only may be in kwargs.
    # ok: python-torch-load-without-weights-only
    return torch.load(path, **kwargs)


def save(model, path):
    # ok: python-torch-load-without-weights-only
    torch.save(model.state_dict(), path)


def more_checkpoints(path):
    # ok: python-torch-load-without-weights-only
    return torch.load(path, map_location="cpu", weights_only=True)
