# Annotated test file for python-tempfile-mktemp. Deliberately vulnerable: do not run.
import tempfile
from tempfile import mktemp


def export(data):
    # ruleid: python-tempfile-mktemp
    path = tempfile.mktemp(suffix=".csv")
    with open(path, "w") as fh:
        fh.write(data)
    return path


def export_imported(data):
    # ruleid: python-tempfile-mktemp
    path = mktemp()
    return path


def export_safe(data):
    # ok: python-tempfile-mktemp
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
        fh.write(data)
        return fh.name


def export_mkstemp():
    # ok: python-tempfile-mktemp
    fd, path = tempfile.mkstemp()
    return fd, path


def workdir():
    # ok: python-tempfile-mktemp
    return tempfile.mkdtemp()


def more_temp_files():
    # ok: python-tempfile-mktemp
    handle = tempfile.NamedTemporaryFile(suffix=".csv")
    # ok: python-tempfile-mktemp
    directory = tempfile.mkdtemp()
    return handle, directory
