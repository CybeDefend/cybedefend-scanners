# Annotated test file for python-yaml-unsafe-load. Deliberately vulnerable: do not run.
import yaml
from ruamel.yaml import YAML
from yaml import CLoader, FullLoader, Loader, SafeLoader


def read_unsafe(stream):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream, Loader=yaml.Loader)


def read_full(stream):
    # FullLoader is reported by python-yaml-full-loader, below the blocking level.
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, yaml.FullLoader)


def read_full_keyword(stream):
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=FullLoader)


def read_full_helper(stream):
    # ok: python-yaml-unsafe-load
    return yaml.full_load(stream)


def read_positional_unsafe(stream):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream, yaml.UnsafeLoader)


def read_c_unsafe(stream):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream, Loader=yaml.CUnsafeLoader)


def read_explicit(stream):
    # ruleid: python-yaml-unsafe-load
    return yaml.unsafe_load(stream)


def read_imported_loader(stream):
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream, Loader=Loader)


def read_c_loader(stream):
    # ruleid: python-yaml-unsafe-load
    return list(yaml.load_all(stream, Loader=CLoader))


def read_default(stream):
    # Before PyYAML 5.1 the default loader builds any object.
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream)


def read_ruamel(stream):
    # ruleid: python-yaml-unsafe-load
    return YAML(typ="unsafe").load(stream)


def read_safe(stream):
    # ok: python-yaml-unsafe-load
    return yaml.safe_load(stream)


def read_safe_loader(stream):
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=yaml.SafeLoader)


def read_safe_imported(stream):
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=SafeLoader)


def read_csafe(stream):
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=yaml.CSafeLoader)


def read_ruamel_safe(stream):
    # ok: python-yaml-unsafe-load
    return YAML(typ="safe").load(stream)


def dump(data):
    # ok: python-yaml-unsafe-load
    return yaml.dump(data, Dumper=yaml.Dumper)


class StrictLoader(SafeLoader):
    pass


def read_with_parameter(stream, Loader=StrictLoader):
    # A parameter that happens to be called Loader and defaults to a safe class.
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=Loader)


def read_subclass(stream):
    # ok: python-yaml-unsafe-load
    return yaml.load(stream, Loader=StrictLoader)


try:
    from yaml import CLoader as FastLoader
except ImportError:
    from yaml import Loader as FastLoader


def read_fast(stream):
    # The usual "C loader if available" import: both are the unsafe Loader.
    # ruleid: python-yaml-unsafe-load
    return yaml.load(stream, Loader=FastLoader)
