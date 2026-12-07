# Annotated test file for python-yaml-full-loader. Deliberately vulnerable: do not run.
import json

import yaml
import yaml as yml
from ruamel.yaml import YAML
from yaml import CFullLoader, CSafeLoader, FullLoader, Loader, SafeLoader
from yaml import FullLoader as Full
from yaml import full_load, safe_load


def read_keyword(stream):
    # ruleid: python-yaml-full-loader
    return yaml.load(stream, Loader=yaml.FullLoader)


def read_positional(stream):
    # ruleid: python-yaml-full-loader
    return yaml.load(stream, yaml.FullLoader)


def read_imported_loader(stream):
    # ruleid: python-yaml-full-loader
    return yaml.load(stream, Loader=FullLoader)


def read_renamed_loader(stream):
    # ruleid: python-yaml-full-loader
    return yaml.load(stream, Loader=Full)


def read_c_variant(stream):
    # ruleid: python-yaml-full-loader
    return yaml.load(stream, Loader=CFullLoader)


def read_helper(stream):
    # ruleid: python-yaml-full-loader
    return yaml.full_load(stream)


def read_imported_helper(path):
    with open(path) as handle:
        # ruleid: python-yaml-full-loader
        return full_load(handle)


def read_all(stream):
    # ruleid: python-yaml-full-loader
    return list(yaml.full_load_all(stream))


def read_all_keyword(stream):
    # ruleid: python-yaml-full-loader
    return list(yaml.load_all(stream, Loader=yaml.FullLoader))


def read_module_alias(stream):
    # ruleid: python-yaml-full-loader
    return yml.load(stream, Loader=yml.FullLoader)


async def read_async(reader):
    body = await reader.read()
    # ruleid: python-yaml-full-loader
    return yaml.load(body, Loader=yaml.FullLoader)


def read_safe(stream):
    # ok: python-yaml-full-loader
    return yaml.safe_load(stream)


def read_safe_imported(stream):
    # ok: python-yaml-full-loader
    return safe_load(stream)


def read_safe_all(stream):
    # ok: python-yaml-full-loader
    return list(yaml.safe_load_all(stream))


def read_safe_loader(stream):
    # ok: python-yaml-full-loader
    return yaml.load(stream, Loader=yaml.SafeLoader)


def read_safe_loader_imported(stream):
    # ok: python-yaml-full-loader
    return yaml.load(stream, SafeLoader)


def read_c_safe(stream):
    # ok: python-yaml-full-loader
    return yaml.load(stream, Loader=CSafeLoader)


def read_unsafe_loader(stream):
    # The loaders that always build objects belong to the blocking rule.
    # ok: python-yaml-full-loader
    return yaml.load(stream, Loader=Loader)


def read_unsafe_helper(stream):
    # ok: python-yaml-full-loader
    return yaml.unsafe_load(stream)


def read_default(stream):
    # ok: python-yaml-full-loader
    return yaml.load(stream)


def read_ruamel(stream):
    # ok: python-yaml-full-loader
    return YAML(typ="safe").load(stream)


class Settings:
    def full_load(self, stream):
        return json.load(stream)


def read_lookalike(stream):
    settings = Settings()
    # A method of the same name on an unrelated object.
    # ok: python-yaml-full-loader
    return settings.full_load(stream)


def read_json(stream):
    # ok: python-yaml-full-loader
    return json.load(stream)


class StrictLoader(SafeLoader):
    pass


def read_subclass(stream):
    # ok: python-yaml-full-loader
    return yaml.load(stream, Loader=StrictLoader)


def write(data):
    # ok: python-yaml-full-loader
    return yaml.dump(data, Dumper=yaml.Dumper)
